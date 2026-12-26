//! Parser for the rustc command line the wrapper observes, plus helpers that
//! decide cacheability and predict output paths from the parsed arguments.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use target_lexicon::{Architecture, BinaryFormat, Environment, OperatingSystem, Triple};

use crate::platform::{PanicStrategy, Profile, StripLevel};

/// One `--extern name=path` pair from a rustc invocation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ParsedExternCrate {
    /// Crate name as passed to `--extern` (rustc form, underscores).
    pub crate_name: String,
    /// Path to the dependency's rlib or rmeta.
    pub path: PathBuf,
}

/// The `--json=…unused-externs…` query parameters a rustc invocation carries,
/// used to match cached `unused_extern` JSON notifications against the exact
/// lint configuration that produced them (stow#1871).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnusedExternsRequest {
    /// `true` for `unused-externs-silent` (which also takes precedence when
    /// both `unused-externs` and `unused-externs-silent` are passed); `false`
    /// for non-silent `unused-externs`.
    pub silent: bool,
    /// Canonicalized lint flags affecting `unused_crate_dependencies`
    /// (`--cap-lints` and lint-level flags targeting `unused_crate_dependencies`
    /// or `warnings`), in argv order.
    pub lint_flags: Vec<String>,
}

/// Whether `line` is a complete rustc JSON stderr message with
/// `"$message_type": "artifact"`.
#[must_use]
pub fn is_artifact_notification_json_line(line: &str) -> bool {
    #[derive(Deserialize)]
    struct Envelope<'a> {
        #[serde(rename = "$message_type")]
        message_type: &'a str,
    }

    if !line.contains("\"artifact\"") {
        return false;
    }
    serde_json::from_str::<Envelope<'_>>(line)
        .is_ok_and(|envelope| envelope.message_type == "artifact")
}

/// Remove only complete `{"$message_type":"artifact",…}` JSON lines from
/// captured rustc `stderr`.
///
/// Preserves every other line (diagnostics, warnings, clippy lints,
/// `unused_extern`, `future_incompat`, `timings`, non-JSON or non-UTF-8 lines)
/// with their exact original bytes, line endings, and order.
#[must_use]
pub fn strip_artifact_notification_lines(stderr: &[u8]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(stderr.len());
    for line_with_ending in stderr.split_inclusive(|&byte| byte == b'\n') {
        let stripped = line_with_ending
            .strip_suffix(b"\n")
            .unwrap_or(line_with_ending);
        let stripped = stripped.strip_suffix(b"\r").unwrap_or(stripped);
        let is_artifact =
            std::str::from_utf8(stripped).is_ok_and(is_artifact_notification_json_line);
        if !is_artifact {
            kept.extend_from_slice(line_with_ending);
        }
    }
    kept
}

/// The subset of a rustc command line that determines cache identity and
/// output layout.
///
/// Populated by [`ParsedRustcArgs::parse`]; fields are `Option` where the
/// corresponding flag may be absent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ParsedRustcArgs {
    /// `--crate-name` value; a parse without one fails.
    pub crate_name: String,
    /// `--crate-type` list, split on `,`.
    pub crate_types: Vec<String>,
    /// `--edition` value when explicitly supplied.
    pub edition: Option<String>,
    /// `feature="…"` values collected from `--cfg` flags.
    pub features: BTreeSet<String>,
    /// Every other `--cfg` value: build-script `cargo:rustc-cfg` output and
    /// `--cfg` flags from `RUSTFLAGS`. They select code at compile time, so
    /// they are compile identity, kept separate from features because the
    /// semantic tuple registries index on is features only.
    pub cfgs: BTreeSet<String>,
    /// The same non-feature `--cfg` values in argv order with duplicates
    /// kept. Cargo emits one `--cfg` per build-script directive, so a cfg
    /// set by both `RUSTFLAGS` and the build script appears twice; telling
    /// the two sources apart needs the count, which the set loses.
    pub cfg_args: Vec<String>,
    /// `--check-cfg` specifications observed on argv.
    pub check_cfgs: Vec<String>,
    /// `--emit` kinds, deduplicated.
    pub emit: BTreeSet<String>,
    /// `--json` kinds, deduplicated.
    pub json: BTreeSet<String>,
    /// `--error-format` value when explicitly supplied.
    pub error_format: Option<String>,
    /// `--color` value when explicitly supplied.
    pub color: Option<String>,
    /// `--diagnostic-width` value when explicitly supplied.
    pub diagnostic_width: Option<String>,
    /// Whether `-v` or `--verbose` was passed.
    pub verbose: bool,
    /// Canonicalized lint flags affecting `unused_crate_dependencies`
    /// (`--cap-lints` and lint-level flags targeting `unused_crate_dependencies`
    /// or `warnings`), in argv order (stow#1871).
    pub unused_externs_lint_flags: Vec<String>,
    /// All `--cap-lints` values observed on argv, in order.
    pub cap_lints: Vec<String>,
    /// All explicit lint-level flags (`-A`, `-W`, `-D`, `-F`, `--force-warn`)
    /// normalized to `(canonical_flag, normalized_lint_name)`, in argv order.
    pub lint_flags: Vec<(String, String)>,
    /// The `.rs` input file, when one was passed.
    pub input_path: Option<PathBuf>,
    /// `--target` triple, or `None` for an implicit host target.
    pub target: Option<String>,
    /// Primary `-C metadata` value (the first `-C metadata=` passed on argv,
    /// matching Cargo's unit metadata hash).
    pub c_metadata: Option<String>,
    /// All `-C metadata=` values in argv order; rustc hashes every value into
    /// the crate's SVH and symbol mangling, so additional values are preserved
    /// instead of overwriting earlier ones.
    pub c_metadata_values: Vec<String>,
    /// `--out-dir` directory.
    pub out_dir: Option<PathBuf>,
    /// `-C extra-filename` suffix (empty when absent).
    pub extra_filename: String,
    /// `-C opt-level` value.
    pub opt_level: Option<String>,
    /// `-C debuginfo` value.
    pub debuginfo: Option<String>,
    /// `-C panic` value.
    pub panic_strategy: Option<String>,
    /// `-C debug-assertions` value.
    pub debug_assertions: Option<bool>,
    /// `-C overflow-checks` value.
    pub overflow_checks: Option<bool>,
    /// `-C strip` value.
    pub strip: Option<String>,
    /// `-L native=…` search paths.
    pub native_search_paths: Vec<PathBuf>,
    /// All `-L` directories that rustc searches for native static libraries
    /// (`-L native=…`, `-L all=…`, and bare `-L …`), preserved in argv order
    /// so bundled `-l static` archives resolve identically to rustc (`stow#1880`).
    pub native_link_search_dirs: Vec<PathBuf>,
    /// Non-`native=` `-L` search path specifications (`dependency=`, `crate=`,
    /// `framework=`, `all=`, or bare path).
    pub library_search_paths: Vec<String>,
    /// All `-l` native library link specifications in argv order.
    pub link_libs: Vec<String>,
    /// `-l static…` specifications whose `bundle` modifier resolves to enabled
    /// (`+bundle`, rustc's default for `static` unless `-bundle` overrides it).
    pub bundled_static_libs: Vec<String>,
    /// The `OUT_DIR` cargo exports to the rustc invocation of a crate that
    /// `links` — where the unit's own build script wrote. Never parsed
    /// from argv (it arrives as an environment variable): callers
    /// populating a `ParsedRustcArgs` inside a rustc-wrapper process set
    /// it from `std::env::var_os("OUT_DIR")`.
    pub build_script_out_dir: Option<PathBuf>,
    /// Whether Cargo exported `CARGO_BIN_NAME` on this rustc invocation —
    /// set on every `[[bin]]` and `[[example]]` target and never on a
    /// `custom-build` unit, so a binary whose name begins with
    /// `build_script_` is never mistaken for a build script. Never parsed
    /// from argv: callers inside a rustc-wrapper process populate it from
    /// the invocation's environment.
    pub cargo_bin_name: bool,
    /// `--extern` pairs, sorted by crate name then path.
    pub extern_crates: Vec<ParsedExternCrate>,
    /// Whether bare `--extern proc_macro` was passed on argv (preserved when
    /// running `rustc --emit=dep-info`, `stow#1880`).
    pub extern_proc_macro: bool,
    /// Bare `--extern <name>` arguments (without `=path`, excluding rustc's
    /// sysroot `proc_macro`) that resolve implicitly through `-L` search paths.
    pub bare_externs: Vec<String>,
    /// Flags that explicitly disqualify caching (`--sysroot`, `-o`, `--test`,
    /// `--print`, `--pretty`, `--unpretty`, `--explain`, `--help`, `-h`,
    /// `--version`, `-V`, `-`).
    pub uncacheable_flags: Vec<String>,
    /// Unrecognized flags or unexpected positional arguments (fail-closed:
    /// never silently dropped while still caching).
    pub unrecognized_flags: Vec<String>,
    /// `-Z embed-metadata` value. Nightly cargo passes this flag on every
    /// unit, so it is toolchain identity rather than custom codegen; it
    /// changes the produced rlib, so it participates in the compile key.
    pub embed_metadata: Option<bool>,
    /// Whether the produced object files carry LLVM bitcode. rustc embeds
    /// bitcode unless `-C embed-bitcode=no`, the value cargo passes to every
    /// unit that no LTO consumer needs bitcode from; a unit compiled with
    /// bitcode is a different artifact, so it participates in the compile
    /// key.
    pub embed_bitcode: bool,
    /// The `-C` / `-Z` options the registry identity does not model,
    /// normalized to their `-C key=value` / `-Z key=value` spellings —
    /// argv only. Cargo puts every applicable `RUSTFLAGS` /
    /// `CARGO_ENCODED_RUSTFLAGS` token on the argv, and rustc never reads
    /// the variables, so argv is the one stream that says which flags the
    /// unit actually compiled with — a host unit under `--target` gets no
    /// env flags on argv precisely because cargo did not apply them.
    /// Kept in argv order and folded into the compile key in that order:
    /// rustc applies repeated options left to right (`-C target-feature=-a
    /// -C target-feature=+a` and the reverse compile differently), so two
    /// invocations share one identity only when they spell the same
    /// options in the same order.
    pub extra_codegen: Vec<String>,
    /// The `-C` options that steer only the final link step, normalized to
    /// their `key=value` spelling, in argv order (the linker sees them in
    /// that order). Inert for a unit that never
    /// reaches the linker, and part of the compile key for one that does —
    /// see [`ParsedRustcArgs::link_options_reaching_the_linker`]. An
    /// artifact linked with mold and one linked with lld are different
    /// bytes, so they are different keys rather than both being refused.
    pub link_options: Vec<String>,
    /// Identity-neutral `--remap-path-prefix FROM=TO` mappings whose target
    /// starts with [`STOW_VIRTUAL_ROOT_PREFIX`] (`stow-ci://`), stored as
    /// `(from, to)` pairs. Never enters `extra_codegen` or compile keys; used
    /// to verify that a local build carried complete deterministic path
    /// remapping before uploading to a remote bucket (`stow#1881`).
    pub virtual_path_remaps: Vec<(String, String)>,
}

/// A task must restore all linked library outputs. Apple dynamic
/// libraries carry the producer's install name, Windows dynamic libraries
/// need import libraries, and standalone C libraries lack a Rust output.
pub(crate) fn public_library_outputs<'a>(
    kinds: impl Iterator<Item = &'a str>,
    target: &str,
    link: bool,
) -> bool {
    let mut rust = false;
    let mut c = false;
    let mut dynamic = false;
    for kind in kinds {
        rust |= matches!(kind, "lib" | "rlib");
        c |= matches!(kind, "cdylib" | "staticlib");
        dynamic |= matches!(kind, "cdylib" | "dylib");
    }
    if dynamic && (target.contains("-apple-") || (link && target.contains("-windows-"))) {
        return false;
    }
    !c || rust
}

impl ParsedRustcArgs {
    /// Parse a captured rustc argv into `ParsedRustcArgs` without a working
    /// directory for relative `@response_file` arguments.
    ///
    /// Recognizes the flags cargo passes for dependency compilations.
    /// Unknown `-C` / `-Z` options land in `extra_codegen` rather than
    /// failing, so the invocation is still parsed — they key it
    /// local-only, and the unfoldable ones classify it uncached. Any
    /// unrecognized non-codegen flag lands in `unrecognized_flags` and marks
    /// the invocation uncached (fail-closed).
    ///
    /// # Errors
    /// Returns an error when an argument is not valid UTF-8, a `@response_file`
    /// cannot be read or is relative without `cwd`, a flag that requires a
    /// value is the last argument, an `--extern` pair or codegen boolean is
    /// malformed, or `--crate-name` is missing.
    pub fn parse(args: &[OsString]) -> Result<Self, String> {
        Self::parse_in(args, None)
    }

    /// Parse a captured rustc argv into `ParsedRustcArgs`, resolving relative
    /// `@response_file` paths against `cwd`.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::parse`].
    pub fn parse_in(args: &[OsString], cwd: Option<&Path>) -> Result<Self, String> {
        // Workspace wrappers such as `clippy-driver` receive the wrapped
        // `rustc` executable directly as argv[1] before `@response_file`
        // expansion.
        let rustc_args = match args.split_first() {
            Some((first, rest)) if is_wrapped_rustc_arg(first) => rest,
            _ => args,
        };
        let expanded = expand_response_files(rustc_args, cwd)?;

        let mut parsed = Self {
            crate_name: String::new(),
            crate_types: Vec::new(),
            edition: None,
            features: BTreeSet::new(),
            cfgs: BTreeSet::new(),
            cfg_args: Vec::new(),
            check_cfgs: Vec::new(),
            emit: BTreeSet::new(),
            json: BTreeSet::new(),
            error_format: None,
            color: None,
            diagnostic_width: None,
            verbose: false,
            unused_externs_lint_flags: Vec::new(),
            cap_lints: Vec::new(),
            lint_flags: Vec::new(),
            input_path: None,
            target: None,
            c_metadata: None,
            c_metadata_values: Vec::new(),
            out_dir: None,
            extra_filename: String::new(),
            opt_level: None,
            debuginfo: None,
            panic_strategy: None,
            debug_assertions: None,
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
            embed_bitcode: true,
            extra_codegen: Vec::new(),
            link_options: Vec::new(),
            virtual_path_remaps: Vec::new(),
        };

        let mut iter = expanded.iter();
        while let Some(arg) = iter.next() {
            let Some(arg) = arg.to_str() else {
                return Err(format!(
                    "rustc argument is not valid UTF-8: {}",
                    arg.display()
                ));
            };
            apply_rustc_arg(arg, &mut iter, &mut parsed)?;
        }

        if parsed.crate_name.is_empty() {
            return Err("missing --crate-name in rustc arguments".to_owned());
        }
        parsed.drop_inert_prefer_dynamic();

        Ok(parsed)
    }

    /// The first argument-level disqualifier that prevents this invocation
    /// from ever being cached or restored, if any.
    #[must_use]
    pub fn uncacheable_arg_reason(&self) -> Option<UncachedReason> {
        if let Some(target) = self.target.as_deref() {
            if is_unsafe_target_triple(target) {
                return Some(UncachedReason::CustomTargetJson(target.to_owned()));
            }
            if is_custom_target_json(target)
                && (self.produces_dynamic_library()
                    || self.produces_cdylib()
                    || self.produces_staticlib()
                    || self.is_build_script())
            {
                return Some(UncachedReason::CustomTargetJson(target.to_owned()));
            }
        }
        if let Some(flag) = self.uncacheable_flags.first() {
            return Some(UncachedReason::UncacheableFlag(flag.clone()));
        }
        if let Some(flag) = self.unrecognized_flags.first() {
            return Some(UncachedReason::UnrecognizedFlag(flag.clone()));
        }
        if let Some(bare) = self.bare_externs.first() {
            return Some(UncachedReason::BareExtern(bare.clone()));
        }
        if let Some(emit) = self.unsupported_emit() {
            return Some(UncachedReason::UnsupportedEmit(emit.to_owned()));
        }
        None
    }

    /// The first `--emit` entry outside `{"dep-info", "metadata", "link"}` or
    /// carrying an explicit `kind=path` spelling, if any.
    #[must_use]
    pub fn unsupported_emit(&self) -> Option<&str> {
        self.emit.iter().map(String::as_str).find(|entry| {
            entry.contains('=') || !matches!(*entry, "dep-info" | "metadata" | "link")
        })
    }

    /// Whether every declared `--crate-type` is one stow can restore (either
    /// a single build-script `bin`, or a non-empty list whose members are all
    /// in `{"lib", "rlib", "dylib", "proc-macro", "cdylib", "staticlib"}`,
    /// excluding `cdylib` combined with `dylib`/`proc-macro` which share the
    /// same dynamic-library filename).
    #[must_use]
    pub fn all_crate_types_restorable(&self) -> bool {
        if self.is_build_script() {
            return true;
        }
        if self.produces_cdylib() && self.produces_dynamic_library() {
            return false;
        }
        !self.crate_types.is_empty()
            && self.crate_types.iter().all(|kind| {
                matches!(
                    kind.as_str(),
                    "lib" | "rlib" | "dylib" | "proc-macro" | "cdylib" | "staticlib"
                )
            })
    }

    /// Whether this invocation links any static library with bundling enabled
    /// (`-l static=foo`, `-l static:+bundle=foo`, `-l static:+whole-archive=foo`),
    /// which embeds host/build-script archive bytes directly into the rlib.
    #[must_use]
    pub const fn has_bundled_static_lib(&self) -> bool {
        !self.bundled_static_libs.is_empty()
    }

    /// Whether this invocation carries lint overrides beyond Cargo's canonical
    /// dependency flags (`--cap-lints allow`, `--cap-lints warn` emitted under
    /// `cargo -vv`, `-A`/`--allow`, and Cargo 1.100's
    /// `--force-warn=unused_crate_dependencies` paired with
    /// `--json=…unused-externs-silent…`) that can turn a clean compile into an
    /// error or alter emitted warnings.
    #[must_use]
    pub fn has_consumer_lint_override(&self) -> bool {
        if self
            .cap_lints
            .iter()
            .any(|level| !matches!(level.as_str(), "allow" | "warn"))
        {
            return true;
        }
        let silent_unused_externs = self.json.contains("unused-externs-silent");
        self.lint_flags
            .iter()
            .any(|(flag, lint)| match flag.as_str() {
                "-A" => false,
                "--force-warn" => {
                    !(silent_unused_externs
                        && canonical_rustc_lint(lint) == "unused_crate_dependencies")
                }
                _ => true,
            })
    }

    fn registry_library_exclusion(
        &self,
        package: &str,
        version: &str,
        target: &str,
    ) -> Option<UncachedReason> {
        let Ok(version) = semver::Version::parse(version) else {
            return Some(UncachedReason::InvalidRegistryVersion(version.to_owned()));
        };
        if embeds_build_paths(package, &version) {
            return Some(UncachedReason::EmbeddedBuildPaths);
        }
        if divergent_generated_inputs(
            package,
            &version,
            &self.features,
            self.target.as_deref().unwrap_or(target),
        ) {
            return Some(UncachedReason::UnshareableGeneratedInputs);
        }
        if package == "blake3"
            && blake3_windows_archives(
                &version,
                &self.features,
                self.target.as_deref().unwrap_or(target),
            )
        {
            return Some(UncachedReason::NonReproducibleNativeArchives);
        }
        if package == "ahash"
            && ahash_embeds_keys(
                &version,
                &self.features,
                false,
                self.cfgs.contains("test") || (version.minor >= 8 && self.cfgs.contains("fuzzing")),
            )
        {
            return Some(UncachedReason::CompileTimeRandomness);
        }
        None
    }

    /// Classify this invocation for the cache: a keyed unit — its source
    /// and its normalized extra codegen options — or the reason the
    /// cache can never hold it.
    ///
    /// `source` is the source detection's answer: the unit's immutable
    /// source identity, or the [`UncachedReason`] the detection itself
    /// settled on (no source slot, a registry that is not crates.io, a git
    /// checkout whose commit could not be verified). `primary_package` is
    /// the invocation's own `CARGO_PRIMARY_PACKAGE` fact — passed in
    /// because the deciding process's environment is not the invocation's
    /// under a supervised build.
    #[must_use]
    pub fn unit_class(
        &self,
        source: Result<crate::public_cache::UnitSource, UncachedReason>,
        primary_package: bool,
        target: &str,
    ) -> UnitClass {
        if is_unsafe_target_triple(target) {
            return UnitClass::Uncached(UncachedReason::CustomTargetJson(target.to_owned()));
        }
        let custom_target = is_custom_target_json(target)
            || self.target.as_deref().is_some_and(is_custom_target_json);
        if custom_target
            && (self.produces_dynamic_library()
                || self.produces_cdylib()
                || self.produces_staticlib()
                || self.is_build_script())
        {
            return UnitClass::Uncached(UncachedReason::CustomTargetJson(
                self.target.clone().unwrap_or_else(|| target.to_owned()),
            ));
        }
        if let Some(reason) = self.uncacheable_arg_reason() {
            return UnitClass::Uncached(reason);
        }
        if let Some(reason) = self.uncacheable_sidecar_reason(target) {
            return UnitClass::Uncached(reason);
        }
        if let Ok(crate::public_cache::UnitSource::CratesIo { package, version }) = &source
            && checks_library_inputs(package)
            && !self.is_build_script()
            && let Some(reason) = self.registry_library_exclusion(package, version, target)
        {
            return UnitClass::Uncached(reason);
        }
        let extra_codegen = self.extra_codegen_for(target);
        if !self.all_crate_types_restorable() {
            return UnitClass::Uncached(UncachedReason::UnrestorableCrateType(
                self.crate_types.join(","),
            ));
        }
        if self.c_metadata.is_none() || self.out_dir.is_none() {
            return UnitClass::Uncached(UncachedReason::NoMetadataOrOutDir);
        }
        // Primary packages cache library/rlib/dylib/proc-macro/staticlib units
        // when incremental compilation is off (stow#978), never their own
        // build-script compilations.
        if primary_package && self.is_build_script() {
            return UnitClass::Uncached(UncachedReason::PrimaryPackage);
        }
        for option in &extra_codegen {
            if option.starts_with("-C incremental") {
                return UnitClass::Uncached(UncachedReason::Incremental);
            }
            if is_unfoldable_codegen_option(option) || option == "-C target-cpu=native" {
                return UnitClass::Uncached(UncachedReason::UnfoldableOption(option.clone()));
            }
        }
        match source {
            Err(reason) => UnitClass::Uncached(reason),
            Ok(source) => {
                let effective_target = self.target.as_deref().unwrap_or(target);
                let local_link = !public_library_outputs(
                    self.crate_types.iter().map(String::as_str),
                    effective_target,
                    self.emits_link(),
                );
                let local_only = !extra_codegen.is_empty()
                    || primary_package
                    || ((self.produces_cdylib() || self.produces_staticlib())
                        && self.link_options.iter().any(|option| {
                            // A search path or library argument can select a
                            // different native input under the same spelling.
                            (option.starts_with("link-arg=") || option.starts_with("link-args="))
                                && option != "link-arg=-fuse-ld=mold"
                        }))
                    || self.has_bundled_static_lib()
                    || !matches!(self.link_input_files(), Ok(files) if files.is_empty())
                    || self.has_consumer_lint_override()
                    || custom_target
                    || local_link
                    || matches!(
                        source,
                        crate::public_cache::UnitSource::Git { .. }
                            | crate::public_cache::UnitSource::Path { .. }
                    );
                UnitClass::Keyed {
                    source,
                    extra_codegen,
                    local_only,
                }
            }
        }
    }

    /// Direct file operands of the linker. Scripts and response files
    /// may name further inputs whose resolution is linker-specific.
    ///
    /// # Errors
    /// Returns an error for indirect inputs whose complete contents cannot
    /// be determined from the compiler invocation.
    pub fn link_input_files(&self) -> Result<Vec<std::path::PathBuf>, String> {
        let mut files = Vec::new();
        for option in self.link_options_reaching_the_linker() {
            let Some((kind, value)) = option.split_once('=') else {
                continue;
            };
            let args: Vec<_> = match kind {
                "link-arg" => vec![value],
                "link-args" => value.split_ascii_whitespace().collect(),
                _ => continue,
            };
            for arg in args {
                for operand in arg.strip_prefix("-Wl,").unwrap_or(arg).split(',') {
                    if operand.starts_with('@')
                        || operand.starts_with("-T")
                        || [
                            "--script",
                            "--version-script",
                            "--dynamic-list",
                            "--retain-symbols-file",
                            "--just-symbols",
                            "--symbol-ordering-file",
                            "--dependency-file",
                            "--default-script",
                            "-Wl,@",
                            "-order_file",
                            "-sectcreate",
                            "-unexported_symbols_list",
                            "-filelist",
                            "-exported_symbols_list",
                            "/DEF:",
                            "/WHOLEARCHIVE:",
                        ]
                        .iter()
                        .any(|prefix| operand.starts_with(prefix))
                    {
                        return Err(format!("indirect linker input {operand}"));
                    }
                    if operand.starts_with('-') {
                        continue;
                    }
                    let path = std::path::Path::new(operand);
                    if matches!(
                        path.extension().and_then(std::ffi::OsStr::to_str),
                        Some("ld" | "lds" | "rsp" | "map" | "tbd")
                    ) {
                        return Err(format!("indirect linker input {operand}"));
                    }
                    // Object operands need no suffix. An unresolved operand
                    // must not become an input-free cache hit.
                    files.push(path.to_owned());
                }
            }
        }
        Ok(files)
    }

    /// The link-only `-C` options that actually reach a link step here,
    /// which is what the compile key has to carry.
    ///
    /// The cache stores two shapes (see [`Self::is_restorable_artifact`]):
    /// rlibs, which rustc never links, and dynamic libraries, which it
    /// does. For an rlib the options are inert — nothing in the archive
    /// depends on which linker would have been invoked — and that is where
    /// essentially all of a dependency graph lives, so an rlib's key is
    /// exactly what it was before link options were modeled.
    ///
    /// For a dynamic library they are not inert. `-C link-arg` carries
    /// arbitrary text: `-L/opt/custom/lib` changes which library is linked,
    /// `-Wl,-rpath=` changes what is found at run time, `-lfoo` links in
    /// something else entirely, and `link-self-contained` swaps the bundled
    /// runtime for the system one. Two such units are different artifacts,
    /// so they take different keys — serving one for the other would hand
    /// over a different program, and refusing to cache either would cost
    /// the cache every proc-macro in a build that chose its own linker.
    #[must_use]
    pub fn link_options_reaching_the_linker(&self) -> Vec<String> {
        if self.invokes_the_linker() {
            canonical_link_options(&self.link_options)
        } else {
            Vec::new()
        }
    }

    /// Whether any `--crate-type` makes rustc run the linker. `lib`/`rlib`
    /// do not (rustc writes an archive of the crate's own objects and defers
    /// linking to whatever consumes it), and neither does `staticlib`; every
    /// other output is a linked image. Cargo compiles all of a lib target's
    /// declared crate types in one invocation, so a dependency declaring
    /// `crate-type = ["lib", "cdylib"]` links in the same rustc run that
    /// produces the cacheable rlib.
    #[must_use]
    fn invokes_the_linker(&self) -> bool {
        self.crate_types
            .iter()
            .any(|kind| matches!(kind.as_str(), "proc-macro" | "dylib" | "cdylib" | "bin"))
    }

    /// Whether the invocation produces an artifact stow can restore: every
    /// declared crate type is restorable (or it is a single build-script `bin`),
    /// both `-C metadata` and `--out-dir` are present, and no argument-level
    /// disqualifier (`--target *.json`, `--sysroot`, `-o`, `--test`, unknown
    /// flags, bare `--extern`, unsupported `--emit`, `-C save-temps`,
    /// `-Z profile`, `-C incremental`) is present.
    #[must_use]
    pub fn is_restorable_artifact(&self) -> bool {
        self.all_crate_types_restorable()
            && self.c_metadata.is_some()
            && self.out_dir.is_some()
            && self.uncacheable_arg_reason().is_none()
            && self
                .target
                .as_deref()
                .is_none_or(|target| self.uncacheable_sidecar_reason(target).is_none())
            && !self.extra_codegen.iter().any(|option| {
                option.starts_with("-C incremental") || is_unfoldable_codegen_option(option)
            })
    }

    /// Whether any `--crate-type` is `dylib` (excluding `proc-macro`).
    #[must_use]
    pub fn produces_dylib(&self) -> bool {
        self.crate_types.iter().any(|kind| kind == "dylib")
    }

    /// Whether debuginfo emission is active (neither omitted/`0`/`none` nor
    /// stripped via `-C strip=debuginfo` or `-C strip=symbols`).
    #[must_use]
    pub fn debuginfo_enabled(&self) -> bool {
        let enabled = !matches!(self.debuginfo.as_deref(), None | Some("0" | "none"));
        let stripped = matches!(self.strip.as_deref(), Some("debuginfo" | "symbols"));
        enabled && !stripped
    }

    /// Effective `-C split-debuginfo` value for `target`: the last explicit
    /// `-C split-debuginfo=…` on argv, else rustc's own default (`packed` on
    /// Apple and Windows MSVC targets, `off` elsewhere).
    #[must_use]
    pub fn effective_split_debuginfo(&self, target: &str) -> &str {
        if let Some(explicit) = self
            .extra_codegen
            .iter()
            .rev()
            .find_map(|opt| opt.strip_prefix(SPLIT_DEBUGINFO_OPTION))
        {
            return explicit;
        }
        if target.contains("-apple-") || target.ends_with("-msvc") {
            "packed"
        } else {
            "off"
        }
    }

    /// Whether `-C rpath` is enabled or an explicit `-install_name` linker flag
    /// is present, meaning an Apple `dylib`'s `LC_ID_DYLIB` does not bake the
    /// raw `--out-dir` path (`stow#1880`).
    #[must_use]
    pub fn has_rpath_or_install_name(&self) -> bool {
        let rpath_enabled = self
            .extra_codegen
            .iter()
            .rev()
            .find_map(|opt| {
                let rest = opt.strip_prefix("-C ")?;
                if rest == "rpath" {
                    return Some(true);
                }
                let value = rest.strip_prefix("rpath=")?;
                Some(!matches!(value, "no" | "n" | "off" | "false"))
            })
            .unwrap_or(false);
        if rpath_enabled {
            return true;
        }
        self.link_options
            .iter()
            .any(|opt| opt.contains("-install_name"))
    }

    /// rustc defaults to linking when no --emit option is present.
    #[must_use]
    pub fn emits_link(&self) -> bool {
        self.emit.is_empty() || self.emit.contains("link")
    }

    /// Whether this invocation produces sibling sidecar artifacts that stow
    /// does not capture and materialize (`.dwo`/`.dwp` on Linux/ELF, loose
    /// `.rcgu.o` or `.dSYM` for linked Apple images with debuginfo, Windows
    /// `dylib` import libraries `.dll.lib`/`.dll.exp`/`.dll.a`, or MSVC `.pdb`
    /// files for linked images with debuginfo) (`stow#1880`).
    #[must_use]
    pub fn uncacheable_sidecar_reason(&self, target: &str) -> Option<UncachedReason> {
        if !self.emits_link() {
            return None;
        }
        let effective_target = self.target.as_deref().unwrap_or(target);
        let split = self.effective_split_debuginfo(effective_target);
        let is_apple = effective_target.contains("-apple-");
        let is_windows = effective_target.contains("-windows-");
        let is_msvc = effective_target.ends_with("-msvc");

        if is_windows {
            if self.produces_dylib() || self.produces_cdylib() {
                return Some(UncachedReason::UncapturedSidecar(
                    "windows-dylib-import-lib".to_owned(),
                ));
            }
            if is_msvc
                && self.invokes_the_linker()
                && self.debuginfo_enabled()
                && matches!(split, "packed" | "unpacked")
            {
                return Some(UncachedReason::UncapturedSidecar("msvc-pdb".to_owned()));
            }
            if !is_msvc && self.debuginfo_enabled() && matches!(split, "packed" | "unpacked") {
                return Some(UncachedReason::UncapturedSidecar(format!(
                    "split-debuginfo={split}"
                )));
            }
            return None;
        }

        if is_apple {
            if self.invokes_the_linker()
                && self.debuginfo_enabled()
                && matches!(split, "packed" | "unpacked")
            {
                let label = if split == "packed" {
                    "apple-dsym"
                } else {
                    "apple-split-debuginfo-unpacked"
                };
                return Some(UncachedReason::UncapturedSidecar(label.to_owned()));
            }
            return None;
        }

        if matches!(split, "unpacked" | "packed") {
            return Some(UncachedReason::UncapturedSidecar(format!(
                "split-debuginfo={split}"
            )));
        }
        None
    }

    /// Whether any `--crate-type` is `proc-macro`.
    #[must_use]
    pub fn is_proc_macro(&self) -> bool {
        self.crate_types.iter().any(|kind| kind == "proc-macro")
    }

    /// Whether any `--crate-type` is `lib` or `rlib`.
    #[must_use]
    pub fn produces_rlib(&self) -> bool {
        self.crate_types
            .iter()
            .any(|kind| kind == "lib" || kind == "rlib")
    }

    /// Whether any `--crate-type` is `proc-macro` or `dylib`.
    #[must_use]
    pub fn produces_dynamic_library(&self) -> bool {
        self.crate_types
            .iter()
            .any(|kind| kind == "proc-macro" || kind == "dylib")
    }

    /// Whether any `--crate-type` is `cdylib`.
    #[must_use]
    pub fn produces_cdylib(&self) -> bool {
        self.crate_types.iter().any(|kind| kind == "cdylib")
    }

    /// Whether any `--crate-type` is `staticlib`.
    #[must_use]
    pub fn produces_staticlib(&self) -> bool {
        self.crate_types.iter().any(|kind| kind == "staticlib")
    }

    /// Whether any `--crate-type` is `bin`.
    #[must_use]
    pub fn is_binary(&self) -> bool {
        self.crate_types.iter().any(|kind| kind == "bin")
    }

    /// Whether this is the binary Cargo compiles for a package's
    /// `custom-build` target (`build_script_<stem>` from `package.build`,
    /// without `CARGO_BIN_NAME`, and declaring `bin` as its sole crate type).
    #[must_use]
    pub fn is_build_script(&self) -> bool {
        self.crate_types.len() == 1
            && self.crate_types[0] == "bin"
            && !self.cargo_bin_name
            && is_build_script_crate_name(&self.crate_name)
    }

    /// Whether `--json` includes `artifacts` (cargo's artifact-notification
    /// channel the capture wrapper relies on).
    #[must_use]
    pub fn requests_json_artifact_notifications(&self) -> bool {
        self.json.contains("artifacts")
    }

    /// The `--json=…unused-externs…` request parameters for this invocation,
    /// or `None` when `--json` asked for neither `unused-externs` nor
    /// `unused-externs-silent` (stow#1871).
    #[must_use]
    pub fn unused_externs_request(&self) -> Option<UnusedExternsRequest> {
        let silent = if self.json.contains("unused-externs-silent") {
            true
        } else if self.json.contains("unused-externs") {
            false
        } else {
            return None;
        };
        Some(UnusedExternsRequest {
            silent,
            lint_flags: self.unused_externs_lint_flags.clone(),
        })
    }

    /// Path of the emitted `.rlib` under `--out-dir`
    /// (`lib<name><extra-filename>.rlib`), or `None` when the invocation does
    /// not produce an rlib or has no `--out-dir`.
    #[must_use]
    pub fn output_rlib_path(&self) -> Option<PathBuf> {
        let out_dir = self.out_dir.as_ref()?;
        if !self.produces_rlib() {
            return None;
        }
        Some(out_dir.join(format!(
            "lib{}{}.rlib",
            self.crate_name, self.extra_filename
        )))
    }

    /// Path of the emitted `.rmeta` under `--out-dir`
    /// (`lib<name><extra-filename>.rmeta`), or `None` without `--out-dir`.
    #[must_use]
    pub fn output_rmeta_path(&self) -> Option<PathBuf> {
        let out_dir = self.out_dir.as_ref()?;
        Some(out_dir.join(format!(
            "lib{}{}.rmeta",
            self.crate_name, self.extra_filename
        )))
    }

    /// Path of the emitted dynamic library under `--out-dir`, named per the
    /// binary format of the triple the unit compiles for (`lib*.so` /
    /// `lib*.dylib` / `*.dll`): its `--target`, or `host` — the triple the
    /// compiling rustc reports — for a host unit that spells none.
    ///
    /// Returns `Ok(None)` when the invocation produces no dynamic library.
    ///
    /// # Errors
    /// Returns an error when a dynamic library is produced but `--out-dir` is
    /// absent, or when the triple the output is named under is unparseable or
    /// has an unsupported binary format.
    pub fn output_dynamic_library_path(&self, host: &str) -> Result<Option<PathBuf>, String> {
        if !self.produces_dynamic_library() {
            return Ok(None);
        }
        let out_dir = self
            .out_dir
            .as_ref()
            .ok_or_else(|| "dynamic library output requires --out-dir".to_owned())?;
        let (prefix, extension) = dynamic_library_naming(self.target.as_deref().unwrap_or(host))?;

        Ok(Some(out_dir.join(format!(
            "{prefix}{}{}.{}",
            self.crate_name, self.extra_filename, extension
        ))))
    }

    /// Path of the build-script executable under `--out-dir`
    /// (`build_script_build<extra-filename><exe-suffix>`), named per
    /// `host` — build scripts run on the host and carry no `--target` —
    /// or `Ok(None)` when this is not a build script or `--out-dir` is
    /// absent.
    ///
    /// # Errors
    /// Returns an error when the triple the output is named under is
    /// unparseable.
    pub fn output_build_script_path(&self, host: &str) -> Result<Option<PathBuf>, String> {
        if !self.is_build_script() {
            return Ok(None);
        }
        self.output_binary_path(host)
    }

    /// Path of the linked image stow stores beside the rlib and rmeta: the
    /// dynamic library of a `proc-macro` or `dylib` unit, or a build
    /// script's executable. `Ok(None)` when the invocation produces
    /// neither.
    ///
    /// # Errors
    /// Propagates [`Self::output_dynamic_library_path`]'s and
    /// [`Self::output_build_script_path`]'s errors.
    pub fn output_linked_image_path(&self, host: &str) -> Result<Option<PathBuf>, String> {
        if let Some(path) = self.output_dynamic_library_path(host)? {
            return Ok(Some(path));
        }
        self.output_build_script_path(host)
    }

    /// Path of the emitted dep-info file under `--out-dir`
    /// (`<name><extra-filename>.d`), or `None` without `--out-dir`.
    #[must_use]
    pub fn output_dep_info_path(&self) -> Option<PathBuf> {
        let out_dir = self.out_dir.as_ref()?;
        Some(out_dir.join(format!("{}{}.d", self.crate_name, self.extra_filename)))
    }

    /// Path of the emitted binary under `--out-dir`
    /// (`<name><extra-filename><exe-suffix>`), or `Ok(None)` when the
    /// invocation is not a `bin` crate or has no `--out-dir`.
    ///
    /// # Errors
    /// Returns an error when the triple the output is named under — the
    /// unit's `--target`, or `host` for a host unit — is unparseable.
    pub fn output_binary_path(&self, host: &str) -> Result<Option<PathBuf>, String> {
        let Some(out_dir) = self.out_dir.as_ref() else {
            return Ok(None);
        };
        if !self.is_binary() {
            return Ok(None);
        }
        Ok(Some(out_dir.join(format!(
            "{}{}{}",
            self.crate_name,
            self.extra_filename,
            executable_suffix(self.target.as_deref().unwrap_or(host))?
        ))))
    }

    /// Path of the emitted `cdylib` dynamic library under `--out-dir`
    /// (`lib<name><extra-filename>.so` / `.dylib` / `<name><extra-filename>.dll`),
    /// or `Ok(None)` when the invocation produces no cdylib.
    ///
    /// # Errors
    /// Returns an error when a cdylib is produced without `--out-dir` or
    /// the target triple is unparseable or has an unsupported binary format.
    pub fn output_cdylib_path(&self, host: &str) -> Result<Option<PathBuf>, String> {
        if !self.produces_cdylib() {
            return Ok(None);
        }
        let out_dir = self
            .out_dir
            .as_ref()
            .ok_or_else(|| "cdylib output requires --out-dir".to_owned())?;
        let (prefix, extension) = dynamic_library_naming(self.target.as_deref().unwrap_or(host))?;
        Ok(Some(out_dir.join(format!(
            "{prefix}{}{}.{}",
            self.crate_name, self.extra_filename, extension
        ))))
    }

    /// Path of the emitted `staticlib` archive under `--out-dir`
    /// (`<name><extra-filename>.lib` on Windows MSVC;
    /// `lib<name><extra-filename>.a` elsewhere), or `Ok(None)` when the
    /// invocation produces no staticlib.
    ///
    /// # Errors
    /// Returns an error when a staticlib is produced without `--out-dir` or
    /// the target triple is unparseable.
    pub fn output_staticlib_path(&self, host: &str) -> Result<Option<PathBuf>, String> {
        if !self.produces_staticlib() {
            return Ok(None);
        }
        let out_dir = self
            .out_dir
            .as_ref()
            .ok_or_else(|| "staticlib output requires --out-dir".to_owned())?;
        let (prefix, extension) = staticlib_naming(self.target.as_deref().unwrap_or(host))?;
        Ok(Some(out_dir.join(format!(
            "{prefix}{}{}.{}",
            self.crate_name, self.extra_filename, extension
        ))))
    }

    /// Path of the artifact a downstream crate would link against: the
    /// `.rlib`, then the binary, then the dynamic library, then the staticlib.
    ///
    /// # Errors
    /// Propagates [`Self::output_binary_path`]'s,
    /// [`Self::output_dynamic_library_path`]'s and
    /// [`Self::output_staticlib_path`]'s errors when the triple the output is
    /// named under is unparseable or its format unsupported.
    pub fn output_link_path(&self, host: &str) -> Result<Option<PathBuf>, String> {
        if let Some(path) = self.output_rlib_path() {
            return Ok(Some(path));
        }
        if let Some(path) = self.output_binary_path(host)? {
            return Ok(Some(path));
        }
        if let Some(path) = self.output_dynamic_library_path(host)? {
            return Ok(Some(path));
        }
        if let Some(path) = self.output_cdylib_path(host)? {
            return Ok(Some(path));
        }
        self.output_staticlib_path(host)
    }

    /// The profile this invocation compiles with, absent flags defaulting
    /// to rustc's own values: `opt-level=0`, debug assertions on only at
    /// `opt-level=0`, overflow checks following debug assertions, and
    /// `panic=unwind`. Every consumer of a profile — the compile key, the
    /// index rows, the unit graph comparison — reads it here.
    ///
    /// # Errors
    /// Returns an error when `-C debuginfo`, `-C panic` or `-C strip` carry
    /// values outside the set rustc documents.
    pub fn profile(&self) -> Result<Profile, String> {
        let opt_level = self.opt_level.clone().unwrap_or_else(|| "0".to_owned());
        let debug_assertions = self.debug_assertions.unwrap_or(opt_level == "0");
        Ok(Profile {
            debuginfo: parse_debuginfo_level(self.debuginfo.as_deref())?,
            debug_assertions,
            overflow_checks: self.overflow_checks.unwrap_or(debug_assertions),
            panic: parse_panic_strategy(self.panic_strategy.as_deref())?,
            strip: parse_strip_level(self.strip.as_deref())?,
            opt_level,
        })
    }
}

/// The environment variable whose value a compile can embed as the
/// builder's checkout path.
pub const MANIFEST_DIR_ENV: &str = "CARGO_MANIFEST_DIR";

/// One environment-variable dependency recorded by `rustc` in a `.d`
/// dep-info file (`# env-dep:NAME=value`, or `# env-dep:NAME` when unset).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct EnvDep {
    /// Environment variable name, unescaped from rustc's dep-info format.
    pub name: String,
    /// `None` when the variable was unset during compilation; `Some(value)`
    /// when set (including `Some("")` for an empty value).
    pub value: Option<String>,
}

/// Escape an environment-variable name or value the way `rustc` writes
/// `# env-dep:` lines (`compiler/rustc_interface/src/passes.rs::escape_dep_env`).
#[must_use]
pub fn escape_dep_env(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str(r"\\"),
            '\n' => escaped.push_str(r"\n"),
            '\r' => escaped.push_str(r"\r"),
            '\0' => escaped.push_str(r"\0"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Reverse [`escape_dep_env`] for `# env-dep:` lines parsed from a rustc `.d`
/// dep-info file.
#[must_use]
pub fn unescape_dep_env(escaped: &str) -> String {
    let mut out = String::with_capacity(escaped.len());
    let mut chars = escaped.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') | None => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('0') => out.push('\0'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parse every `# env-dep:` entry from a rustc `.d` dep-info file, returning
/// a sorted, deduplicated list.
///
/// rustc writes `# env-dep:NAME=value` for a variable that was set (with
/// `\\`, `\n`, `\r`, `\0` escaped) and `# env-dep:NAME` for one that was
/// unset.
#[must_use]
pub fn parse_dep_info_env_deps(dep_info: &str) -> Vec<EnvDep> {
    let mut deps = Vec::new();
    for line in dep_info.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let Some(rest) = line.strip_prefix("# env-dep:") else {
            continue;
        };
        let (name, value) = match rest.split_once('=') {
            Some((raw_name, raw_value)) => (
                unescape_dep_env(raw_name),
                Some(unescape_dep_env(raw_value)),
            ),
            None => (unescape_dep_env(rest), None),
        };
        if !name.is_empty() {
            deps.push(EnvDep { name, value });
        }
    }
    deps.sort();
    deps.dedup();
    deps
}

/// Format one [`EnvDep`] as the `# env-dep:...` line rustc and Cargo expect
/// in a `.d` dep-info file (without a trailing newline).
#[must_use]
pub fn format_dep_info_env_dep(dep: &EnvDep) -> String {
    dep.value.as_ref().map_or_else(
        || format!("# env-dep:{}", escape_dep_env(&dep.name)),
        |value| {
            format!(
                "# env-dep:{}={}",
                escape_dep_env(&dep.name),
                escape_dep_env(value)
            )
        },
    )
}

/// Whether `name` is Cargo's ephemeral per-target-directory `OUT_DIR`
/// variable.
///
/// Crates routinely read via `include!(concat!(env!("OUT_DIR"), ...))`
/// and must not partition local cache hits across worktrees or target dirs.
#[must_use]
pub fn is_ephemeral_out_dir_env(name: &str) -> bool {
    crate::env_name::eq(name, "OUT_DIR")
}

/// Canonical placeholder replacing an invocation's ephemeral `OUT_DIR` prefix
/// in `cargo:rustc-env=KEY=VAL` directives and `# env-dep:` records.
pub const OUT_DIR_ENV_PLACEHOLDER: &str = "$OUT_DIR";

/// Normalize an environment variable value rooted at `out_dir` to `$OUT_DIR`.
///
/// Exact matches become `$OUT_DIR` and descendant paths become `$OUT_DIR/<rel>`
/// using forward slashes. Values outside `out_dir` are returned unchanged.
#[must_use]
pub fn normalize_out_dir_env_value(value: &str, out_dir: Option<&std::path::Path>) -> String {
    let Some(out_dir) = out_dir else {
        return value.to_owned();
    };
    let strip_against = |root: &std::path::Path| -> Option<String> {
        let root_str = root.to_str()?;
        let root_trimmed = root_str.trim_end_matches(['/', '\\']);
        if root_trimmed.is_empty() {
            return None;
        }
        if value == root_trimmed || value == root_str {
            return Some(OUT_DIR_ENV_PLACEHOLDER.to_owned());
        }
        let rest = value.strip_prefix(root_trimmed)?;
        let rel = rest.strip_prefix('/').or_else(|| rest.strip_prefix('\\'))?;
        let unix_rel = rel.replace('\\', "/");
        Some(format!("{OUT_DIR_ENV_PLACEHOLDER}/{unix_rel}"))
    };
    if let Some(normalized) = strip_against(out_dir) {
        return normalized;
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(canonical) = std::fs::canonicalize(out_dir)
        && canonical != out_dir
        && let Some(normalized) = strip_against(&canonical)
    {
        return normalized;
    }
    value.to_owned()
}

/// Parse every `# env-dep:` line in a rustc `.d` dep-info file, excluding
/// Cargo's ephemeral per-target-directory `OUT_DIR`.
#[must_use]
pub fn parse_tracked_env_deps(dep_info: &str) -> Vec<EnvDep> {
    parse_tracked_env_deps_with_out_dir(dep_info, None)
}

/// Parse `# env-dep:` lines in a rustc `.d` dep-info file, normalizing `out_dir`.
///
/// Excludes Cargo's ephemeral set `OUT_DIR` (while preserving unset
/// `# env-dep:OUT_DIR` records so `option_env!("OUT_DIR")` cannot collide
/// between unset and set builds) and normalizes any value rooted under
/// `out_dir` to `$OUT_DIR/...` so crates like `mime_guess` match across build
/// directories and between CI and local machines.
#[must_use]
pub fn parse_tracked_env_deps_with_out_dir(
    dep_info: &str,
    out_dir: Option<&std::path::Path>,
) -> Vec<EnvDep> {
    parse_dep_info_env_deps(dep_info)
        .into_iter()
        .filter(|dep| !(is_ephemeral_out_dir_env(&dep.name) && dep.value.is_some()))
        .map(|mut dep| {
            if let Some(value) = dep.value.as_mut() {
                *value = normalize_out_dir_env_value(value, out_dir);
            }
            dep
        })
        .collect()
}

/// Portable Cargo package-metadata environment variables folded into
/// `local_fingerprint` (`stow#1881`).
///
/// Because their values are already part of the pre-compile fingerprint, a
/// crate reading only these via `env!()` / `option_env!()` never collides
/// across workspace-inherited version bumps and stays bucket-portable under
/// its exact fingerprinted entry key.
pub const FINGERPRINTED_PORTABLE_ENV_VARS: [&str; 15] = [
    "CARGO_CRATE_NAME",
    "CARGO_PKG_VERSION",
    "CARGO_PKG_VERSION_MAJOR",
    "CARGO_PKG_VERSION_MINOR",
    "CARGO_PKG_VERSION_PATCH",
    "CARGO_PKG_VERSION_PRE",
    "CARGO_PKG_NAME",
    "CARGO_PKG_AUTHORS",
    "CARGO_PKG_DESCRIPTION",
    "CARGO_PKG_HOMEPAGE",
    "CARGO_PKG_REPOSITORY",
    "CARGO_PKG_LICENSE",
    "CARGO_PKG_LICENSE_FILE",
    "CARGO_PKG_RUST_VERSION",
    "CARGO_PKG_README",
];

/// Whether an environment-variable dependency is portable package metadata.
///
/// Covered variables in [`FINGERPRINTED_PORTABLE_ENV_VARS`] carry no machine
/// paths or caller secrets and may therefore travel to a shared remote bucket
/// alongside their recorded [`EnvDep`] list.
#[must_use]
pub fn is_bucket_portable_env_dep(name: &str) -> bool {
    crate::env_name::eq_any(name, &FINGERPRINTED_PORTABLE_ENV_VARS)
}

/// Whether every recorded [`EnvDep`] is safe to upload to a shared remote
/// bucket.
#[must_use]
pub fn env_deps_are_bucket_portable(env_deps: &[EnvDep]) -> bool {
    env_deps
        .iter()
        .all(|dep| is_bucket_portable_env_dep(&dep.name))
}

/// Whether a rustc dep-info file records that the compile read
/// `CARGO_MANIFEST_DIR` through `env!` or `option_env!`.
///
/// rustc writes one `# env-dep:NAME=value` line per environment variable
/// the compile read (`# env-dep:NAME` when it was unset), after the
/// make-rule lines. A unit that read the manifest directory carries the
/// builder's absolute path in its output, so its executable is not
/// relocatable to another machine.
#[must_use]
pub fn dep_info_reads_manifest_dir(dep_info: &str) -> bool {
    parse_dep_info_env_deps(dep_info)
        .iter()
        .any(|dep| dep.name == MANIFEST_DIR_ENV)
}

/// The classification one rustc invocation gets: keyed under a source
/// identity the cache can express, or excluded with its reason, so no
/// call site can store or serve a unit the scope excludes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnitClass {
    /// The unit carries an immutable source identity and a restorable
    /// shape: the cache keys it.
    Keyed {
        /// Where the unit's source of truth lives.
        source: crate::public_cache::UnitSource,
        /// The sorted, normalized `-C`/`-Z` options the registry
        /// identity does not model — folded into the compile key.
        extra_codegen: Vec<String>,
        /// Whether this unit's own identity restricts it to the local cache
        /// (git/path source, extra codegen, primary package, or staticlib).
        local_only: bool,
    },
    /// The cache never holds this unit — never stored, never served.
    Uncached(UncachedReason),
}

impl UnitClass {
    /// Whether the unit's own identity already forbids a remote lookup —
    /// a git/path source, extra codegen, primary package, or staticlib —
    /// before its dependencies' reach is even folded in.
    #[must_use]
    pub const fn source_local_only(&self) -> bool {
        match self {
            Self::Keyed { local_only, .. } => *local_only,
            Self::Uncached(_) => false,
        }
    }

    /// Whether this compile could have been a public-cache miss — keyed
    /// under an identity that is itself remote-lookupable. A dep-tainted
    /// unit is still missable by this measure (its own identity is a
    /// public one), which is what the local-dependency build accounting
    /// counts (stow#734); a git or codegen-keyed unit is not (stow#1006).
    #[must_use]
    pub const fn remote_missable(&self) -> bool {
        matches!(self, Self::Keyed { .. }) && !self.source_local_only()
    }
}

/// Why a unit is uncached: the reason a debug line names next to the
/// crate name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UncachedReason {
    /// Fresh random constants are part of this compilation's output.
    CompileTimeRandomness,
    /// The library exposes paths from the producer's temporary directory.
    EmbeddedBuildPaths,
    /// Repeated native builds produced conflicting archive bytes.
    NonReproducibleNativeArchives,
    /// The build script generates divergent or non-portable files.
    UnshareableGeneratedInputs,
    /// The registry identity does not identify a package version.
    InvalidRegistryVersion(String),
    /// The input file sits under neither a registry `src/` slot nor a
    /// cargo `git/checkouts/` slot — a path dependency, a workspace
    /// member or a vendored copy.
    PathSource,
    /// `CARGO_PRIMARY_PACKAGE` was set on the invocation — the crate the
    /// user is building is never cached.
    PrimaryPackage,
    /// `-C incremental` on the invocation: incremental objects depend on
    /// the incremental work directory, which the key cannot see.
    Incremental,
    /// A `-C`/`-Z` option whose output depends on a file or a location
    /// the key cannot see.
    UnfoldableOption(String),
    /// No crate type stow restores: `cdylib`, `staticlib`, `bin` and
    /// friends.
    UnrestorableCrateType(String),
    /// A restorable shape without `-C metadata` or `--out-dir`.
    NoMetadataOrOutDir,
    /// A registry package whose source is not crates.io — it must never
    /// take the crates.io identity of the same name and version.
    NonCratesIoRegistry,
    /// A git checkout whose resolved commit could not be read or whose
    /// `<short id>` directory is not a prefix of it — the identity the
    /// source would have keyed under cannot be verified.
    GitIdentityFailed,
    /// `--target` names a custom target specification file (`.json` or a path
    /// with directory components) rather than a built-in target triple.
    CustomTargetJson(String),
    /// A rustc flag whose output shape or semantics cannot be cached
    /// (`--sysroot`, `-o`, `--test`, `--print`, `--pretty`, `--unpretty`,
    /// `--explain`, `--help`, `-h`, `--version`, `-V`, `-vV`, `-`).
    UncacheableFlag(String),
    /// A bare `--extern <name>` (without `=path`, other than sysroot
    /// `proc_macro`) resolved implicitly via `-L` search paths.
    BareExtern(String),
    /// An `--emit` kind outside `{"dep-info", "metadata", "link"}` or
    /// carrying an explicit `kind=path` spelling.
    UnsupportedEmit(String),
    /// An unrecognized flag or unexpected positional argument (fail-closed:
    /// never silently dropped while caching).
    UnrecognizedFlag(String),
    /// The invocation emits sibling sidecar files (`.dwo`/`.dwp`, Apple
    /// `.dSYM`/loose `.rcgu.o`, Windows `dylib` import libraries, or MSVC
    /// `.pdb`) that stow does not capture (`stow#1880`).
    UncapturedSidecar(String),
}

/// The build coordinates that can change a registry library's eligibility.
#[derive(Clone, Copy, Debug)]
pub struct LibraryBuild<'a> {
    /// Exact compiler release of the slice or graph.
    pub rustc_version: &'a str,
    /// Platform of this unit, including host transitions.
    pub target: &'a str,
    /// Cargo profile of the library.
    pub profile: crate::node_profile::NodeProfile,
    /// Whether the library is a build dependency or proc macro.
    pub host_side: bool,
}

fn conflicting_arborium_grammar(package: &str) -> bool {
    matches!(
        package,
        "arborium-bash"
            | "arborium-c"
            | "arborium-c-sharp"
            | "arborium-css"
            | "arborium-dockerfile"
            | "arborium-elixir"
            | "arborium-go"
            | "arborium-hcl"
            | "arborium-java"
            | "arborium-jq"
            | "arborium-jsdoc"
            | "arborium-json"
            | "arborium-kotlin"
            | "arborium-lua"
            | "arborium-nix"
            | "arborium-php"
            | "arborium-powershell"
            | "arborium-python"
            | "arborium-ruby"
            | "arborium-rust"
            | "arborium-scala"
            | "arborium-sql"
            | "arborium-starlark"
            | "arborium-swift"
            | "arborium-toml"
            | "arborium-xml"
            | "arborium-yaml"
    )
}

type CaptureVariant = (&'static str, &'static [&'static str]);

impl LibraryBuild<'_> {
    const WIN_ARM64: &'static str = "aarch64-pc-windows-msvc";
    const WIN_X64: &'static str = "x86_64-pc-windows-msvc";

    // stow#2349. Use the same candidates for the stored-row fast path
    // and the exact version and feature check on a compiler invocation.
    fn native_capture_variants(self, package: &str) -> &'static [CaptureVariant] {
        use crate::node_profile::NodeProfile::{Dev, Release};
        if self.rustc_version == "1.100.1" && matches!(self.target, Self::WIN_X64 | Self::WIN_ARM64)
        {
            return self.windows_capture_variants(package);
        }
        match (
            self.rustc_version,
            self.target,
            self.profile,
            self.host_side,
            package,
        ) {
            (
                "1.100.1",
                "aarch64-apple-darwin" | "aarch64-apple-ios" | "aarch64-apple-ios-sim",
                Dev,
                false,
                "boring-sys2",
            ) => &[("4.15.15", &["pq-experimental"])],
            (
                "1.100.1",
                "aarch64-apple-darwin" | "aarch64-apple-ios" | "aarch64-apple-ios-sim",
                Release,
                false,
                "libz-ng-sys",
            ) => &[("1.1.33", &[])],
            ("1.100.1", "aarch64-apple-darwin", Release, false, "libmimalloc-sys") => {
                &[("0.1.49", &[]), ("0.1.49", &["no_thp"])]
            }
            (
                "1.100.1",
                "aarch64-apple-ios" | "aarch64-apple-ios-sim",
                Release,
                false,
                "libmimalloc-sys",
            ) => &[("0.1.49", &["no_thp"])],
            ("1.100.1", "aarch64-apple-ios-sim", Release, false, "tikv-jemalloc-sys") => &[
                (
                    "0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7",
                    &[
                        "background_threads_runtime_support",
                        "default",
                        "profiling",
                        "stats",
                    ],
                ),
                (
                    "0.7.1+5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8",
                    &["unprefixed_malloc_on_supported_platforms"],
                ),
            ],
            ("1.100.1", "x86_64-unknown-linux-gnu", Dev, false, "libz-sys")
            | ("1.99.1", "aarch64-apple-darwin", Dev, false, "libz-sys") => {
                &[("1.1.33", &["cmake", "libc", "zlib-ng"])]
            }
            ("1.99.1", "aarch64-apple-darwin", Dev, false, "opusic-sys") => {
                &[("0.7.7", &["bundled", "default"])]
            }
            ("1.99.1", "aarch64-apple-darwin", Dev, false, "tikv-jemalloc-sys") => &[
                (
                    "0.7.1+5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8",
                    &["background_threads_runtime_support"],
                ),
                (
                    "0.7.1+5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8",
                    &[
                        "background_threads_runtime_support",
                        "override_allocator_on_supported_platforms",
                        "unprefixed_malloc_on_supported_platforms",
                    ],
                ),
            ],
            _ => &[],
        }
    }

    fn windows_capture_variants(self, package: &str) -> &'static [CaptureVariant] {
        use crate::node_profile::NodeProfile::{Dev, Release};
        match (self.target, self.profile, self.host_side, package) {
            (Self::WIN_ARM64, Dev | Release, false, "onig_sys") => &[("69.9.3", &[])],
            (Self::WIN_ARM64, Dev | Release, false, "tree-sitter-swift") => &[("0.7.4", &[])],
            (Self::WIN_ARM64, Dev, false, "blake3") => &[
                ("1.8.9", &[]),
                ("1.8.9", &["default", "digest", "std", "traits-preview"]),
                ("1.8.9", &["default", "mmap", "rayon", "serde", "std"]),
                ("1.8.9", &["default", "mmap", "rayon", "std"]),
                ("1.8.9", &["default", "rayon", "std"]),
                ("1.8.9", &["default", "rayon", "std", "traits-preview"]),
                ("1.8.9", &["default", "serde", "std"]),
                ("1.8.9", &["default", "std"]),
                ("1.8.9", &["mmap", "rayon", "std"]),
                ("1.8.9", &["rayon"]),
                ("1.8.9", &["serde", "std"]),
                ("1.8.9", &["std"]),
            ],
            (Self::WIN_ARM64, Dev, false, "blst") => &[
                ("0.3.17", &["default", "no-threads"]),
                ("0.3.17", &["default", "portable"]),
            ],
            (Self::WIN_ARM64, Dev, false, "tree-sitter") => &[("0.27.2", &["default", "std"])],
            (Self::WIN_ARM64, Dev, false, "zstd-sys") | (Self::WIN_X64, Dev, true, "zstd-sys") => {
                &[("2.2.0+zstd.1.6.0", &["legacy", "std", "zdict_builder"])]
            }
            (Self::WIN_ARM64, Release, false, "blake3") => &[
                ("1.8.9", &["default", "rayon", "std", "traits-preview"]),
                ("1.8.9", &["default", "serde", "std"]),
            ],
            (Self::WIN_ARM64, Release, false, "brotlic-sys")
            | (Self::WIN_ARM64 | Self::WIN_X64, Dev, false, "brotlic-sys")
            | (Self::WIN_X64, Dev, true, "brotlic-sys") => &[("0.2.5", &[])],
            (Self::WIN_ARM64, Release, false, "cdivsufsort")
            | (Self::WIN_X64, Dev, true, "cdivsufsort") => &[("2.0.0", &[])],
            (Self::WIN_ARM64, Release, false, "lzma-sys")
            | (Self::WIN_ARM64 | Self::WIN_X64, Dev, false, "lzma-sys") => &[("0.1.20", &[])],
            (Self::WIN_X64, Dev, false, "blake3") => &[
                ("1.8.9", &[]),
                ("1.8.9", &["default", "mmap", "rayon", "serde", "std"]),
                ("1.8.9", &["default", "rayon", "std", "traits-preview"]),
                ("1.8.9", &["mmap", "rayon", "std"]),
                ("1.8.9", &["rayon"]),
                ("1.8.9", &["serde", "std"]),
            ],
            (Self::WIN_X64, Dev, false, "blst") => &[("0.3.17", &["default", "no-threads"])],
            (Self::WIN_X64, Dev, true, "blake3") => &[("1.8.9", &["default", "std"])],
            (Self::WIN_X64, Dev, true, "blst") => &[("0.3.17", &["default"])],
            (Self::WIN_X64, Dev, true, "libz-sys")
            | (Self::WIN_X64, Release, false, "libz-sys") => &[("1.1.33", &["libc"])],
            (Self::WIN_X64, Release, false, "aws-lc-sys") => &[
                ("0.40.0", &["all-bindings", "default", "prebuilt-nasm"]),
                ("0.47.0", &["prebuilt-nasm", "unstable"]),
            ],
            (Self::WIN_X64, Release, false, "liblzma-sys") => {
                &[("0.4.9", &["bindgen"]), ("0.4.9", &["bindgen", "static"])]
            }
            (Self::WIN_X64, Release, false, "libsqlite3-sys") => &[("0.30.1", Self::SQLITE_3_14)],
            (Self::WIN_X64, Release, false, "lmdb-master-sys") => &[("0.2.6", &["default"])],
            (Self::WIN_X64, Release, false, "lz4-sys") => &[("1.11.1+lz4-1.10.0", &[])],
            (Self::WIN_X64, Release, false, "psm") => &[("0.1.32", &[])],
            (Self::WIN_X64, Release, false, "ring") => &[("0.17.14", Self::RING_WITH_WASM_JS)],
            (Self::WIN_X64, Release, false, "zstd-sys") => &[(
                "2.2.0+zstd.1.6.0",
                &["default", "legacy", "std", "zdict_builder"],
            )],
            (Self::WIN_X64, Release, true, "aws-lc-sys") => &[
                ("0.40.0", &["all-bindings", "default", "prebuilt-nasm"]),
                ("0.47.0", &["prebuilt-nasm"]),
                ("0.47.0", &["prebuilt-nasm", "unstable"]),
            ],
            _ => &[],
        }
    }

    // Only the observed captures. Keep compiler-independent rules separate.
    pub(crate) fn affected(self, package: &str) -> bool {
        if !self.native_capture_variants(package).is_empty() {
            return true;
        }
        if matches!(package, "wiggle" | "wasmtime") {
            return self.profile == crate::node_profile::NodeProfile::Dev
                && !self.host_side
                && matches!(
                    (self.rustc_version, self.target, package),
                    ("1.99.1", Self::WIN_X64, "wiggle") | ("1.100.1", "aarch64-apple-darwin", _)
                );
        }
        if self.rustc_version == "1.99.1" {
            return self.profile == crate::node_profile::NodeProfile::Dev
                && !self.host_side
                && matches!(
                    self.target,
                    "aarch64-unknown-linux-gnu" | "aarch64-apple-darwin"
                )
                && package == "libgit2-sys";
        }
        self.affected_1_100_1(package)
    }

    fn affected_1_100_1(self, package: &str) -> bool {
        use crate::node_profile::NodeProfile;
        self.rustc_version == "1.100.1"
            && match self.profile {
                NodeProfile::Release => match (self.target, self.host_side) {
                    (Self::WIN_X64 | Self::WIN_ARM64, false)
                        if matches!(package, "libsqlite3-sys" | "libz-sys") =>
                    {
                        true
                    }
                    (Self::WIN_X64, false) => {
                        package.starts_with("arborium-")
                            || matches!(package, "bzip2-sys" | "lzma-sys" | "ring" | "zstd-sys")
                    }
                    (Self::WIN_X64, true) => package == "psm",
                    (Self::WIN_ARM64, false) => {
                        matches!(
                            package,
                            "ring"
                                | "psm"
                                | "pq-sys"
                                | "zstd-sys"
                                | "liblzma-sys"
                                | "lmdb-master-sys"
                        )
                    }
                    ("x86_64-unknown-linux-gnu" | "aarch64-linux-android", false) => {
                        matches!(package, "libz-sys" | "libz-ng-sys")
                    }
                    ("aarch64-unknown-linux-gnu", false) => {
                        matches!(package, "libz-sys" | "liblzma-sys" | "pq-sys")
                    }
                    ("x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu", true)
                    | ("wasm32-unknown-unknown", false) => package == "libz-sys",
                    _ => false,
                },
                NodeProfile::Dev => self.dev_capture_candidate(package),
            }
    }

    fn dev_capture_candidate(self, package: &str) -> bool {
        match (self.target, self.host_side) {
            ("aarch64-unknown-linux-gnu" | "x86_64-unknown-linux-gnu", _)
                if package == "libnghttp2" =>
            {
                true
            }
            (Self::WIN_X64, false) => {
                package.starts_with("arborium-")
                    || matches!(
                        package,
                        "aws-lc-sys"
                            | "blake3"
                            | "bzip2-sys"
                            | "cranelift-assembler-x64"
                            | "esaxx-rs"
                            | "libdeflate-sys"
                            | "liblzma-sys"
                            | "lmdb-master-sys"
                            | "link-cplusplus"
                            | "onig_sys"
                            | "libnghttp2-sys"
                            | "libsqlite3-sys"
                            | "libz-sys"
                            | "lz4-sys"
                            | "lzma-sys"
                            | "psm"
                            | "ring"
                            | "secp256k1-sys"
                            | "tree-sitter"
                            | "wasmtime-internal-fiber"
                            | "zstd-sys"
                    )
            }
            ("aarch64-unknown-linux-gnu", false) => matches!(
                package,
                "cranelift-assembler-x64"
                    | "knf-rs-sys"
                    | "libdbus-sys"
                    | "libz-ng-sys"
                    | "libz-sys"
                    | "pg_query"
            ),
            ("x86_64-unknown-linux-gnu", false) => {
                matches!(
                    package,
                    "aws-lc-sys"
                        | "libssh2-sys"
                        | "libdbus-sys"
                        | "libz-ng-sys"
                        | "libnghttp2-sys"
                        | "librocksdb-sys"
                        | "liblzma-sys"
                        | "pq-sys"
                        | "libz-sys"
                        | "pg_query"
                        | "whisper-rs-sys"
                )
            }
            ("aarch64-linux-android", false) => package == "libz-sys",
            ("x86_64-unknown-linux-gnu", true) if package == "libz-sys" => true,
            ("aarch64-unknown-linux-gnu" | "x86_64-unknown-linux-gnu", true) => {
                package == "libgit2-sys"
            }
            (Self::WIN_X64, true) => matches!(
                package,
                "aws-lc-sys" | "bzip2-sys" | "libsqlite3-sys" | "psm" | "ring" | "zstd-sys"
            ),
            ("wasm32-unknown-unknown", false) => package == "libsqlite3-sys",
            ("aarch64-pc-windows-msvc", false) => {
                package.starts_with("arborium-")
                    || matches!(
                        package,
                        "aws-lc-sys"
                            | "bzip2-sys"
                            | "libsqlite3-sys"
                            | "libz-sys"
                            | "lzma-sys"
                            | "ring"
                            | "zstd-sys"
                    )
            }
            _ => self.apple_capture_candidate(package),
        }
    }

    fn apple_capture_candidate(self, package: &str) -> bool {
        match (self.target, self.host_side) {
            ("aarch64-apple-ios-sim", false)
                if matches!(package, "librocksdb-sys" | "knf-rs-sys" | "libnghttp2") =>
            {
                true
            }
            ("aarch64-apple-ios", false)
                if matches!(package, "aws-lc-sys" | "knf-rs-sys" | "libnghttp2") =>
            {
                true
            }
            ("aarch64-apple-darwin", _) if matches!(package, "aws-lc-sys" | "rquickjs-sys") => true,
            ("aarch64-apple-darwin" | "aarch64-apple-ios", false)
                if package == "userfaultfd-sys" =>
            {
                true
            }
            ("aarch64-apple-ios" | "aarch64-apple-ios-sim", false)
                if matches!(package, "rquickjs-sys" | "libspa-sys") =>
            {
                true
            }
            ("aarch64-apple-darwin", true) => {
                matches!(package, "libgit2-sys" | "libz-sys" | "libnghttp2")
            }
            ("aarch64-apple-darwin", false)
                if matches!(
                    package,
                    "knf-rs-sys"
                        | "lindera-unidic"
                        | "lindera-ko-dic"
                        | "pq-sys"
                        | "rdkafka-sys"
                        | "tikv-jemalloc-sys"
                        | "webrender"
                        | "pg_query"
                        | "time-tz"
                        | "utoipa-swagger-ui"
                ) =>
            {
                true
            }
            ("aarch64-apple-darwin" | "aarch64-apple-ios" | "aarch64-apple-ios-sim", false) => {
                matches!(
                    package,
                    "apple-cf"
                        | "audiopus_sys"
                        | "libgit2-sys"
                        | "libssh2-sys"
                        | "libz-ng-sys"
                        | "libz-sys"
                        | "openssl-sys"
                )
            }
            _ => false,
        }
    }

    /// Reason a public library must be built locally under these coordinates.
    #[must_use]
    pub fn exclusion(
        self,
        package: &str,
        version: &semver::Version,
        features: &[String],
    ) -> Option<&'static str> {
        if self.affected(package) {
            let mut flags: Vec<_> = features.iter().map(String::as_str).collect();
            flags.sort_unstable();
            if let Some(reason) = self.capture_failure(package, &version.to_string(), &flags) {
                return Some(reason);
            }
        }
        library_cache_exclusion(package, version, features, self.target)
    }

    /// Apply the same check to an admitted node without decoding unrelated features.
    ///
    /// # Errors
    /// A stored package version or feature list is invalid.
    pub fn stored_exclusion(
        self,
        package: &str,
        version: &str,
        features: &str,
    ) -> crate::error::Result<Option<&'static str>> {
        if !self.affected(package) && !checks_library_inputs(package) {
            return Ok(None);
        }
        Ok(self.exclusion(
            package,
            &semver::Version::parse(version)?,
            &serde_json::from_str::<Vec<String>>(features)?,
        ))
    }

    const BUNDLED_SQLITE: &'static [&'static str] =
        &["bundled", "bundled_bindings", "cc", "pkg-config", "vcpkg"];

    const SQLITE_3_14: &'static [&'static str] = &[
        "bundled",
        "bundled_bindings",
        "cc",
        "default",
        "min_sqlite_version_3_14_0",
        "pkg-config",
        "vcpkg",
    ];
    const RING_WITH_WASM_JS: &'static [&'static str] = &[
        "alloc",
        "default",
        "dev_urandom_fallback",
        "std",
        "wasm32_unknown_unknown_js",
    ];
    fn windows_sqlite_conflict(self, version: &str, flags: &[&str]) -> bool {
        matches!(
            (self.target, self.host_side, version, flags),
            (
                Self::WIN_X64,
                true,
                "0.37.0" | "0.40.0",
                Self::BUNDLED_SQLITE
            ) | (
                Self::WIN_X64,
                false,
                "0.30.1" | "0.40.0",
                [
                    "bundled",
                    "bundled_bindings",
                    "cc",
                    "pkg-config",
                    "unlock_notify",
                    "vcpkg",
                ],
            ) | (Self::WIN_X64, false, "0.30.1", Self::SQLITE_3_14)
                | (
                    Self::WIN_X64,
                    false,
                    "0.38.2",
                    [
                        "bundled",
                        "bundled_bindings",
                        "cc",
                        "default",
                        "min_sqlite_version_3_34_1",
                        "pkg-config",
                        "vcpkg",
                    ],
                )
                | (
                    Self::WIN_X64,
                    false,
                    "0.37.0",
                    [
                        "bundled",
                        "bundled_bindings",
                        "cc",
                        "default",
                        "min_sqlite_version_3_34_1",
                        "pkg-config",
                        "unlock_notify",
                        "vcpkg",
                    ],
                )
        )
    }

    // Both profiles on x64 and at least dev on ARM64 disagree for these target libraries.
    fn shared_windows_conflict(package: &str, version: &str, flags: &[&str]) -> bool {
        match (package, version, flags) {
            (name, "2.18.2", []) => conflicting_arborium_grammar(name),
            ("arborium-tree-sitter", "2.18.2", ["default", "std"])
            | ("bzip2-sys", "0.1.13+1.0.8", [])
            | ("lzma-sys", "0.1.20", ["static"])
            | (
                "ring",
                "0.17.14",
                ["alloc", "default", "dev_urandom_fallback"]
                | ["alloc", "default", "dev_urandom_fallback", "std"],
            )
            | ("zstd-sys", "2.2.0+zstd.1.6.0", ["legacy", "std", "zdict_builder", "zstdmt"]) => {
                true
            }
            _ => false,
        }
    }

    fn windows_capture_conflict(self, package: &str, version: &str, flags: &[&str]) -> bool {
        const WIN: &str = "aarch64-pc-windows-msvc";
        const WIN_X64: &str = LibraryBuild::WIN_X64;
        if matches!(self.target, WIN | WIN_X64)
            && !self.host_side
            && Self::shared_windows_conflict(package, version, flags)
        {
            return true;
        }
        if package == "libsqlite3-sys" {
            return self.windows_sqlite_conflict(version, flags);
        }
        matches!(
            (self.target, self.host_side, package, version, flags),
            (
                WIN | WIN_X64,
                false,
                "aws-lc-sys",
                "0.47.0",
                ["prebuilt-nasm"]
            ) | (
                WIN_X64,
                true,
                "aws-lc-sys",
                "0.40.0",
                ["all-bindings", "default", "prebuilt-nasm"]
            ) | (
                WIN_X64,
                true,
                "aws-lc-sys",
                "0.47.0",
                ["prebuilt-nasm"] | ["prebuilt-nasm", "unstable"]
            ) | (
                WIN_X64,
                false,
                "liblzma-sys",
                "0.4.9",
                ["bindgen"] | ["bindgen", "static"]
            ) | (WIN_X64, false, "lmdb-master-sys", "0.2.6", ["default"])
                | (WIN_X64, true, "bzip2-sys", "0.1.13+1.0.8", [])
                | (
                    WIN_X64,
                    true,
                    "ring",
                    "0.17.14",
                    ["alloc", "default", "dev_urandom_fallback"]
                )
                | (WIN_X64, false, "bzip2-sys", "0.1.13+1.0.8", ["static"])
                | (WIN_X64, false, "esaxx-rs", "0.1.10", ["cc", "cpp"])
                | (WIN_X64, false, "link-cplusplus", "1.0.12", ["default"])
                | (WIN_X64, false, "onig_sys", "69.9.3", [])
                | (WIN_X64, false, "ring", "0.17.14", Self::RING_WITH_WASM_JS)
                | (
                    WIN_X64,
                    false,
                    "zstd-sys",
                    "2.2.0+zstd.1.6.0",
                    ["legacy", "std", "zdict_builder"]
                        | ["default" | "experimental", "legacy", "std", "zdict_builder"],
                )
                | (WIN_X64, false, "lz4-sys", "1.11.1+lz4-1.10.0", [])
                | (WIN | WIN_X64, false, "libz-sys", "1.1.33", ["libc"])
                | (
                    WIN_X64,
                    false,
                    "blake3",
                    "1.8.9",
                    ["default", "digest", "std", "traits-preview"]
                        | ["default", "mmap", "rayon", "std"]
                        | ["default", "rayon", "std"]
                        | ["default", "std"],
                )
                | (WIN_X64, false, "libnghttp2-sys", "0.1.13+1.68.1", [])
                | (WIN_X64, _, "psm", "0.1.32", [])
                | (WIN_X64, false, "tree-sitter", "0.20.9", [])
                | (WIN_X64, false, "tree-sitter", "0.27.2", ["default", "std"])
                | (WIN_X64, _, "zstd-sys", "2.2.0+zstd.1.6.0", ["std"])
        )
    }

    fn capture_failure(self, package: &str, version: &str, flags: &[&str]) -> Option<&'static str> {
        if self
            .native_capture_variants(package)
            .iter()
            .any(|&(v, features)| v == version && features == flags)
        {
            if package == "tikv-jemalloc-sys" && self.target == "aarch64-apple-ios-sim" {
                return Some("config.sub rejects the iOS simulator target");
            }
            return Some("produces unshareable generated inputs");
        }
        if matches!(
            (self.rustc_version, package, version, flags),
            ("1.99.1", "wiggle", "36.0.20", [])
                | ("1.100.1", "wiggle", "36.0.23", [])
                | (
                    "1.100.1",
                    "wasmtime",
                    "46.0.3",
                    ["component-model", "runtime"]
                )
        ) {
            return Some("library requires a locally rebuilt proc macro");
        }
        if self.rustc_version == "1.99.1" {
            return (package == "libgit2-sys" && version == "0.18.8+1.9.7" && flags.is_empty())
                .then_some("produces unshareable generated inputs");
        }
        let release = self.profile == crate::node_profile::NodeProfile::Release;
        if !self.host_side
            && matches!(
                (self.target, release),
                ("x86_64-unknown-linux-gnu", false) | ("aarch64-unknown-linux-gnu", true)
            )
            && matches!(
                (package, version, flags),
                ("liblzma-sys", "0.4.9", ["bindgen"])
                    | ("pq-sys", "0.7.10", ["default", "pkg-config"])
            )
        {
            return Some("native search directory contains an archive alias outside its root");
        }
        if self.windows_bundled_conflict(package, version, flags)
            || (release && self.release_capture_conflict(package, version, flags))
        {
            return Some("produces unshareable generated inputs");
        }
        if release {
            return None;
        }
        self.dev_capture_failure(package, version, flags)
    }

    fn windows_bundled_conflict(self, package: &str, version: &str, flags: &[&str]) -> bool {
        if self.host_side || !matches!(self.target, Self::WIN_X64 | Self::WIN_ARM64) {
            return false;
        }
        match (package, version, flags) {
            ("libsqlite3-sys", "0.39.1", Self::BUNDLED_SQLITE) => true,
            ("libz-sys", "1.1.33", ["default", "libc", "stock-zlib"]) => {
                self.target == Self::WIN_X64
                    || self.profile == crate::node_profile::NodeProfile::Release
            }
            _ => false,
        }
    }

    fn release_capture_conflict(self, package: &str, version: &str, flags: &[&str]) -> bool {
        const LINUX_X64: &str = "x86_64-unknown-linux-gnu";
        const ANDROID_ARM64: &str = "aarch64-linux-android";
        const WASM: &str = "wasm32-unknown-unknown";
        if !self.host_side
            && (self.target == Self::WIN_X64
                || (self.target == Self::WIN_ARM64 && matches!(package, "ring" | "zstd-sys")))
            && Self::shared_windows_conflict(package, version, flags)
        {
            return true;
        }
        matches!(
            (self.target, self.host_side, package, version, flags),
            (Self::WIN_X64, true, "psm", "0.1.32", [])
                | (Self::WIN_ARM64, false, "psm", "0.1.32", [])
                | (
                    Self::WIN_ARM64,
                    false,
                    "ring",
                    "0.17.14",
                    Self::RING_WITH_WASM_JS
                )
                | (
                    Self::WIN_ARM64,
                    false,
                    "lmdb-master-sys",
                    "0.2.6",
                    ["default"]
                )
                | (Self::WIN_ARM64, false, "liblzma-sys", "0.4.9", ["bindgen"])
                | (
                    Self::WIN_ARM64,
                    false,
                    "libsqlite3-sys",
                    "0.30.1",
                    Self::SQLITE_3_14
                )
                | (
                    Self::WIN_ARM64,
                    false,
                    "pq-sys",
                    "0.7.10",
                    ["default", "pkg-config"]
                )
                | (
                    Self::WIN_ARM64,
                    false,
                    "zstd-sys",
                    "2.2.0+zstd.1.6.0",
                    ["default", "legacy", "std", "zdict_builder"]
                )
                | (
                    LINUX_X64 | ANDROID_ARM64,
                    false,
                    "libz-ng-sys",
                    "1.1.33",
                    []
                )
                | (
                    LINUX_X64 | "aarch64-unknown-linux-gnu",
                    _,
                    "libz-sys",
                    "1.1.33",
                    ["cmake", "libc", "zlib-ng"]
                )
                | (
                    ANDROID_ARM64 | WASM,
                    false,
                    "libz-sys",
                    "1.1.33",
                    ["cmake", "libc", "zlib-ng"]
                )
                | (
                    WASM,
                    false,
                    "libz-sys",
                    "1.1.33",
                    ["default", "libc", "stock-zlib"]
                )
        )
    }

    fn linux_x64_dev_failure(
        self,
        package: &str,
        version: &str,
        flags: &[&str],
    ) -> Option<&'static str> {
        match (self.host_side, package, version, flags) {
            (true, "libz-sys", "1.1.33", ["cmake", "libc", "zlib-ng"])
            | (false, "libnghttp2-sys", "0.1.13+1.68.1", [])
            | (false, "librocksdb-sys", "0.11.0+8.1.1", ["default", "lz4", "lz4-sys", "static"])
            | (false, "whisper-rs-sys", "0.11.1", []) => {
                Some("produces unshareable generated inputs")
            }
            _ => None,
        }
    }

    fn apple_generated_conflict(self, package: &str, version: &str, flags: &[&str]) -> bool {
        const MAC: &str = "aarch64-apple-darwin";
        const IOS: &str = "aarch64-apple-ios";
        const SIM: &str = "aarch64-apple-ios-sim";
        matches!(
            (self.target, self.host_side, package, version, flags),
            (
                MAC,
                false,
                "webrender",
                "0.70.1",
                ["default", "serde", "static_freetype"]
            ) | (
                MAC,
                false,
                "tikv-jemalloc-sys",
                "0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7",
                ["background_threads_runtime_support", "default", "profiling"],
            ) | (
                MAC,
                false,
                "tikv-jemalloc-sys",
                "0.5.4+5.3.0-patched",
                ["background_threads_runtime_support"],
            ) | (MAC, _, "rquickjs-sys", "0.14.0", ["bindgen", "bindgen-rs"])
                | (
                    IOS | SIM,
                    false,
                    "rquickjs-sys",
                    "0.14.0",
                    ["bindgen", "bindgen-rs"]
                )
                | (
                    MAC | IOS | SIM,
                    false,
                    "libgit2-sys",
                    "0.13.5+1.4.5",
                    ["vendored"]
                )
                | (
                    MAC,
                    false,
                    "libgit2-sys",
                    "0.12.26+1.3.0" | "0.15.2+1.6.4",
                    []
                )
                | (MAC, false, "time-tz", "2.0.0", ["db", "default"])
                | (
                    MAC,
                    false,
                    "utoipa-swagger-ui",
                    "9.0.2",
                    ["axum", "default", "url", "vendored"]
                )
                | (MAC, true, "libgit2-sys", "0.14.2+1.5.1", [])
                | (
                    MAC,
                    true,
                    "libgit2-sys",
                    "0.18.8+1.9.7",
                    [] | ["https", "openssl-sys"]
                )
                | (MAC | IOS | SIM, false, "libgit2-sys", "0.18.8+1.9.7", [])
        )
    }

    fn dev_build_requirement(
        self,
        package: &str,
        version: &str,
        flags: &[&str],
    ) -> Option<&'static str> {
        const MAC: &str = "aarch64-apple-darwin";
        const IOS: &str = "aarch64-apple-ios";
        const SIM: &str = "aarch64-apple-ios-sim";
        if self.host_side {
            return None;
        }
        match (self.target, package, version, flags) {
            (SIM, "librocksdb-sys", "0.8.3+7.4.4", ["default", "lz4", "static"])
            | (SIM, "knf-rs-sys", "0.3.2", ["default"])
            | (SIM, "libnghttp2", "1.68.0", []) => {
                Some("bindgen passes an invalid iOS simulator target to Clang")
            }
            (MAC | IOS, "userfaultfd-sys", "0.6.0", ["default"]) => {
                Some("requires Linux userfaultfd headers")
            }
            (IOS | SIM, "libspa-sys", "0.10.1", []) => {
                Some("requires target PipeWire and SPA libraries")
            }
            (MAC, "lindera-unidic", "5.3.0", ["embed-unidic"])
            | (MAC, "lindera-ko-dic", "5.3.0", ["embed-ko-dic"]) => {
                Some("requires a dictionary download during the build")
            }
            (Self::WIN_X64, "libdeflate-sys", "1.27.0", []) => Some(
                "bundled libdeflate requires C11 atomics unavailable in the selected MSVC mode",
            ),
            (MAC | IOS | SIM, "audiopus_sys", "0.2.2", ["default"]) => {
                Some("bundled Opus requires a CMake policy version unsupported by the builder")
            }
            (MAC, "apple-cf", "0.9.3", ["cg", "cm", "cv", "default", "dispatch", "iosurface"]) => {
                Some("SwiftPM cannot evaluate the bridge manifest in the build sandbox")
            }
            (IOS | SIM, "openssl-sys", "0.9.118", []) => {
                Some("requires a target OpenSSL installation")
            }
            (
                "wasm32-unknown-unknown",
                "libsqlite3-sys",
                "0.39.1",
                ["bundled", "bundled_bindings", "cc", "pkg-config", "vcpkg"],
            ) => Some("requires stdio.h to compile bundled SQLite"),
            (MAC, "pq-sys", "0.7.10", ["default", "pkg-config"]) => {
                Some("reads OUT_DIR outside a relocatable include in test code")
            }
            _ => None,
        }
    }

    fn dev_capture_failure(
        self,
        package: &str,
        version: &str,
        flags: &[&str],
    ) -> Option<&'static str> {
        const MAC: &str = "aarch64-apple-darwin";
        const IOS: &str = "aarch64-apple-ios";
        const SIM: &str = "aarch64-apple-ios-sim";
        const LINUX_ARM64: &str = "aarch64-unknown-linux-gnu";
        const LINUX_X64: &str = "x86_64-unknown-linux-gnu";
        const ANDROID_ARM64: &str = "aarch64-linux-android";
        if let Some(reason) = self.dev_build_requirement(package, version, flags) {
            return Some(reason);
        }
        match (self.target, self.host_side, package, version, flags) {
            _ if self.windows_capture_conflict(package, version, flags)
                || self.apple_generated_conflict(package, version, flags) =>
            {
                Some("produces unshareable generated inputs")
            }
            (MAC, false, "rdkafka-sys", "4.11.1+2.16.0", ["libz", "libz-sys"])
            | (
                LINUX_ARM64 | LINUX_X64,
                true,
                "libgit2-sys",
                "0.18.8+1.9.7",
                ["https", "openssl-sys"],
            )
            | (
                LINUX_ARM64 | LINUX_X64,
                false,
                "libdbus-sys",
                "0.2.7",
                ["cc", "default", "pkg-config", "vendored"],
            )
            | (MAC, _, "aws-lc-sys", "0.40.0", ["all-bindings", "default", "prebuilt-nasm"])
            | (
                LINUX_X64 | MAC | IOS,
                false,
                "aws-lc-sys",
                "0.41.0",
                ["all-bindings", "bindgen", "default", "ssl"],
            )
            | (LINUX_ARM64 | MAC | IOS, false, "knf-rs-sys", "0.3.2", ["default"])
            | (LINUX_X64 | LINUX_ARM64 | MAC, false, "pg_query", "18.1.0", [])
            | (Self::WIN_X64, false, "wasmtime-internal-fiber", "48.0.10", ["std"])
            | (MAC | LINUX_X64, false, "libssh2-sys", "0.3.4", [])
            | (LINUX_ARM64 | Self::WIN_X64, false, "cranelift-assembler-x64", "0.135.10", [])
            | (
                LINUX_ARM64 | LINUX_X64 | Self::WIN_X64,
                false,
                "libz-sys",
                "1.1.33",
                ["libc", "static"],
            )
            | (MAC | IOS | LINUX_ARM64 | LINUX_X64, false, "libz-ng-sys", "1.1.33", [])
            | (LINUX_ARM64 | LINUX_X64, _, "libnghttp2", "1.68.0", [])
            | (MAC, true, "libnghttp2", "1.68.0", [])
            | (IOS, false, "libnghttp2", "1.68.0", [])
            | (Self::WIN_X64, false, "secp256k1-sys", "0.10.1", ["alloc", "recovery", "std"])
            | (MAC, _, "libz-sys", "1.1.33", ["cmake", "libc", "zlib-ng"])
            | (
                IOS | SIM | ANDROID_ARM64,
                false,
                "libz-sys",
                "1.1.33",
                ["cmake", "libc", "zlib-ng"],
            )
            | (MAC | IOS | SIM, false, "openssl-sys", "0.9.118", ["openssl-src", "vendored"]) => {
                Some("produces unshareable generated inputs")
            }
            (LINUX_X64, ..) => self.linux_x64_dev_failure(package, version, flags),
            _ => None,
        }
    }
}

pub(crate) fn checks_library_inputs(package: &str) -> bool {
    matches!(package, "ahash" | "blake3" | "cranelift-assembler-x64")
        || !generated_input_rules(package).is_empty()
}

struct GeneratedInputRule {
    target: Option<&'static str>,
    versions: &'static [&'static str],
    features: &'static [&'static str],
}

fn divergent_generated_inputs<'a>(
    package: &str,
    version: &semver::Version,
    features: impl IntoIterator<Item = &'a String>,
    target: &str,
) -> bool {
    let rules = generated_input_rules(package);
    if rules.is_empty() {
        return false;
    }
    let version = version.to_string();
    let mut actual = features.into_iter().map(String::as_str).collect::<Vec<_>>();
    actual.sort_unstable();
    rules.iter().any(|rule| {
        rule.target.is_none_or(|platform| platform == target)
            && rule.versions.contains(&version.as_str())
            && rule.features == actual
    })
}

// Exact capture failures (stow#2159, stow#2173). Cargo supplies package
// names and installed bundles can carry rustc spellings.
fn generated_input_rules(package: &str) -> &'static [GeneratedInputRule] {
    const LINUX: Option<&str> = Some("aarch64-unknown-linux-gnu");
    const MAC: Option<&str> = Some("aarch64-apple-darwin");
    const JEMALLOC_054: &str = "0.5.4+5.3.0-patched";
    const JEMALLOC_061: &str = "0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7";
    const JEMALLOC_071: &str = "0.7.1+5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8";
    match package {
        // 0.3.1 writes Rust source in HashMap iteration order on every host.
        "font-awesome-as-a-crate" | "font_awesome_as_a_crate" => &[GeneratedInputRule {
            target: None,
            versions: &["0.3.1"],
            features: &[],
        }],
        "opusic-sys" | "opusic_sys" => &[GeneratedInputRule {
            target: LINUX,
            versions: &["0.7.7"],
            features: &["bundled", "default"],
        }],
        "minify-html-common" | "minify_html_common" => &[GeneratedInputRule {
            target: LINUX,
            versions: &["0.0.3"],
            features: &[],
        }],
        "libssh2-sys" | "libssh2_sys" => &[GeneratedInputRule {
            target: LINUX,
            versions: &["0.3.3", "0.3.4"],
            features: &[],
        }],
        "libgit2-sys" | "libgit2_sys" => &[GeneratedInputRule {
            target: LINUX,
            versions: &["0.13.5+1.4.5"],
            features: &["vendored"],
        }],
        "curl-sys" | "curl_sys" => &[GeneratedInputRule {
            target: LINUX,
            versions: &["0.4.91+curl-8.22.0"],
            features: &["openssl-sys", "ssl"],
        }],
        "libffi-sys" | "libffi_sys" => &[GeneratedInputRule {
            target: MAC,
            versions: &["4.2.2"],
            features: &["std"],
        }],
        "libnghttp2-sys" | "libnghttp2_sys" => &[GeneratedInputRule {
            target: MAC,
            versions: &["0.1.13+1.68.1"],
            features: &[],
        }],
        "tikv-jemalloc-sys" | "tikv_jemalloc_sys" => &[
            GeneratedInputRule {
                target: MAC,
                versions: &[JEMALLOC_061],
                features: &["background_threads_runtime_support"],
            },
            GeneratedInputRule {
                target: LINUX,
                versions: &[JEMALLOC_054, JEMALLOC_061, JEMALLOC_071],
                features: &["background_threads_runtime_support"],
            },
            GeneratedInputRule {
                target: LINUX,
                versions: &[JEMALLOC_054],
                features: &[
                    "background_threads_runtime_support",
                    "default",
                    "unprefixed_malloc_on_supported_platforms",
                ],
            },
            GeneratedInputRule {
                target: LINUX,
                versions: &[JEMALLOC_061],
                features: &["background_threads_runtime_support", "default", "stats"],
            },
            GeneratedInputRule {
                target: LINUX,
                versions: &[JEMALLOC_071],
                features: &[
                    "background_threads",
                    "background_threads_runtime_support",
                    "default",
                    "profiling",
                    "stats",
                    "unprefixed_malloc_on_supported_platforms",
                ],
            },
        ],
        _ => &[],
    }
}

// These releases expose the generated file list in the library. From
// 0.120.0 only the executable reads it.
fn embeds_build_paths(package: &str, version: &semver::Version) -> bool {
    package == "cranelift-assembler-x64"
        && version.pre.is_empty()
        && version.build.is_empty()
        && matches!(
            (version.major, version.minor, version.patch),
            (0, 117, 0..=2) | (0, 118, 0) | (0, 119, 0..=1)
        )
}

// In these two releases build.rs selects x64 assembly or intrinsics
// unless pure, and ARM64 NEON unless pure or no_neon. The resulting
// MSVC archives differed between captures of the same unit.
fn blake3_windows_archives<'a>(
    version: &semver::Version,
    features: impl IntoIterator<Item = &'a String>,
    target: &str,
) -> bool {
    if !matches!((version.major, version.minor, version.patch), (1, 8, 2 | 7))
        || !version.pre.is_empty()
        || !version.build.is_empty()
    {
        return false;
    }
    let arm = match target {
        "x86_64-pc-windows-msvc" => false,
        "aarch64-pc-windows-msvc" => true,
        _ => return false,
    };
    !features
        .into_iter()
        .any(|feature| feature == "pure" || (arm && feature == "no_neon"))
}

/// Why the registry library must compile in its consumer's build.
/// Build-script binaries are separate units.
#[must_use]
pub fn library_cache_exclusion<'a>(
    package: &str,
    version: &semver::Version,
    features: impl IntoIterator<Item = &'a String>,
    target: &str,
) -> Option<&'static str> {
    if embeds_build_paths(package, version) {
        return Some("embeds temporary build paths");
    }
    if !generated_input_rules(package).is_empty() {
        return divergent_generated_inputs(package, version, features, target)
            .then_some("produces unshareable generated inputs");
    }
    if package == "blake3" {
        return blake3_windows_archives(version, features, target)
            .then_some("produces non-reproducible native archives");
    }
    // ahash 0.6 and 0.7 add runtime-rng in build.rs on these OSes.
    // Cargo's graph and published rows omit this cfg. Actual rustc
    // arguments already carry it and need no inference.
    (package == "ahash"
        && ahash_embeds_keys(
            version,
            features,
            matches!((version.major, version.minor), (0, 6 | 7))
                && target.split('-').any(|part| {
                    matches!(
                        part,
                        "linux"
                            | "android"
                            | "windows"
                            | "darwin"
                            | "ios"
                            | "freebsd"
                            | "openbsd"
                            | "dragonfly"
                            | "solaris"
                            | "illumos"
                            | "fuchsia"
                            | "redox"
                            | "cloudabi"
                            | "haiku"
                            | "vxworks"
                            | "emscripten"
                            | "wasi"
                            | "wasip1"
                            | "wasip2"
                            | "wasip3"
                    )
                }),
            false,
        ))
    .then_some("embeds compile-time randomness")
}

fn ahash_embeds_keys<'a>(
    version: &semver::Version,
    features: impl IntoIterator<Item = &'a String>,
    mut runtime: bool,
    force_compile: bool,
) -> bool {
    // crates.io lists const-random as mandatory from 0.1.5 through 0.2.13.
    if matches!(
        (version.major, version.minor, version.patch),
        (0, 1, 5..=20) | (0, 2, 0..=13)
    ) {
        return true;
    }
    let mut compile = false;
    for feature in features {
        match feature.as_str() {
            "compile-time-rng" => compile = true,
            "runtime-rng" => runtime = true,
            "std" if (version.major, version.minor) == (0, 5) => runtime = true,
            _ => {}
        }
    }
    compile && (!runtime || force_compile)
}

/// Check a stored registry unit without decoding unrelated feature lists.
///
/// # Errors
/// Returns a parse error for a malformed registry identity.
pub fn stored_library_cache_exclusion(
    package: &str,
    version: &str,
    features_json: &str,
    target: &str,
) -> crate::error::Result<Option<&'static str>> {
    if !checks_library_inputs(package) {
        return Ok(None);
    }
    Ok(library_cache_exclusion(
        package,
        &semver::Version::parse(version)?,
        &serde_json::from_str::<Vec<String>>(features_json)?,
        target,
    ))
}

/// Expand `@response_file` arguments using rustc's own rules: split on
/// newlines, preserve whitespace and empty arguments, no quoting or
/// escaping, and no recursive `@` expansion.
///
/// # Errors
/// Returns an error if a response-file argument is non-UTF-8, empty (`@`),
/// relative when `cwd` is `None`, or unreadable as UTF-8.
pub fn expand_response_files(
    args: &[OsString],
    cwd: Option<&Path>,
) -> Result<Vec<OsString>, String> {
    let mut expanded = Vec::with_capacity(args.len());
    for arg in args {
        let Some(text) = arg.to_str() else {
            if arg.as_encoded_bytes().starts_with(b"@") {
                return Err(format!(
                    "rustc response file argument is not valid UTF-8: {}",
                    arg.display()
                ));
            }
            expanded.push(arg.clone());
            continue;
        };
        let Some(raw_path) = text.strip_prefix('@') else {
            expanded.push(arg.clone());
            continue;
        };
        if raw_path.is_empty() {
            return Err("empty @response_file argument in rustc invocation".to_owned());
        }
        let path = Path::new(raw_path);
        let resolved = if path.is_relative() {
            let cwd = cwd.ok_or_else(|| {
                format!("relative rustc response file `@{raw_path}` requires a working directory")
            })?;
            cwd.join(path)
        } else {
            path.to_path_buf()
        };
        let contents = std::fs::read_to_string(&resolved).map_err(|error| {
            format!("read rustc response file `{}`: {error}", resolved.display())
        })?;
        expanded.extend(contents.lines().map(OsString::from));
    }
    Ok(expanded)
}

/// Whether `arg` is a leading wrapped `rustc` executable name passed to
/// workspace wrappers like `clippy-driver`.
fn is_wrapped_rustc_arg(arg: &OsStr) -> bool {
    let Some(text) = arg.to_str() else {
        return false;
    };
    if text.is_empty() || text.starts_with('-') || text.starts_with('@') {
        return false;
    }
    Path::new(text)
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("rustc") || name.eq_ignore_ascii_case("rustc.exe")
        })
}

/// Whether `target` names a custom `.json` target specification file.
#[must_use]
pub fn is_custom_target_json(target: &str) -> bool {
    !target.is_empty()
        && target != "."
        && target != ".."
        && Path::new(target)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

/// Whether `target` is an unsafe non-`.json` target spelling (empty, `.`, `..`,
/// or carrying path separators) that can never be cached safely.
#[must_use]
pub fn is_unsafe_target_triple(target: &str) -> bool {
    target.is_empty()
        || target == "."
        || target == ".."
        || (!is_custom_target_json(target) && (target.contains('/') || target.contains('\\')))
}

/// Whether `target` names a custom `.json` target specification or a
/// non-single-component path instead of a built-in target triple.
#[must_use]
pub fn is_custom_target_spec(target: &str) -> bool {
    is_custom_target_json(target) || is_unsafe_target_triple(target)
}

/// Normalize a rustc lint name: hyphens become underscores and a leading
/// `rustc::` tool prefix is stripped.
fn canonical_rustc_lint(raw_lint: &str) -> String {
    let normalized = raw_lint.replace('-', "_");
    normalized
        .strip_prefix("rustc::")
        .unwrap_or(&normalized)
        .to_owned()
}

/// Options whose output depends on a file or a location the compile key
/// cannot see — never folded, always uncached.
fn is_unfoldable_codegen_option(option: &str) -> bool {
    let Some((prefix, rest)) = option.split_once(' ') else {
        return false;
    };
    let (name, value) = match rest.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (rest, None),
    };
    let enabled = !matches!(value, Some("no" | "n" | "off" | "false"));
    match prefix {
        "-C" => {
            matches!(name, "profile-use" | "profile-sample-use")
                || (name == "save-temps" && enabled)
        }
        "-Z" => {
            matches!(name, "codegen-backend" | "llvm-plugins" | "temps-dir")
                || (name == "profile" && enabled)
                || name.starts_with("split-dwarf")
                || name.starts_with("self-profile")
                || name.starts_with("dump-")
        }
        _ => false,
    }
}

fn apply_rustc_arg<'a>(
    arg: &str,
    iter: &mut impl Iterator<Item = &'a OsString>,
    parsed: &mut ParsedRustcArgs,
) -> Result<(), String> {
    match arg {
        "--crate-name" => apply_crate_name(next_str(iter, "--crate-name")?, parsed),
        "--crate-type" => apply_crate_types(next_str(iter, "--crate-type")?, parsed),
        "--edition" => apply_edition(next_str(iter, "--edition")?, parsed),
        "--target" => apply_target(next_str(iter, "--target")?, parsed),
        "--cfg" => apply_cfg(next_str(iter, "--cfg")?, parsed),
        "--check-cfg" => apply_check_cfg(next_str(iter, "--check-cfg")?, parsed),
        "--out-dir" => parsed.out_dir = Some(PathBuf::from(next_os(iter, "--out-dir")?)),
        "--extern" => {
            parse_extern_crate(next_os(iter, "--extern")?.clone(), parsed)?;
        }
        "--emit" => {
            parse_emit_kinds(next_str(iter, "--emit")?, parsed);
        }
        "--json" => {
            parse_json_kinds(next_str(iter, "--json")?, parsed);
        }
        "--error-format" => {
            parsed.error_format = Some(next_str(iter, "--error-format")?.to_owned());
        }
        "--color" => {
            parsed.color = Some(next_str(iter, "--color")?.to_owned());
        }
        "--diagnostic-width" => {
            parsed.diagnostic_width = Some(next_str(iter, "--diagnostic-width")?.to_owned());
        }
        "-v" | "--verbose" => {
            parsed.verbose = true;
        }
        "--cap-lints" => {
            apply_cap_lints(next_str(iter, "--cap-lints")?, parsed);
        }
        "-A" | "--allow" => {
            apply_lint_flag("-A", next_str(iter, arg)?, parsed);
        }
        "-W" | "--warn" => {
            apply_lint_flag("-W", next_str(iter, arg)?, parsed);
        }
        "-D" | "--deny" => {
            apply_lint_flag("-D", next_str(iter, arg)?, parsed);
        }
        "-F" | "--forbid" => {
            apply_lint_flag("-F", next_str(iter, arg)?, parsed);
        }
        "--force-warn" => {
            apply_lint_flag("--force-warn", next_str(iter, "--force-warn")?, parsed);
        }
        "-C" | "--codegen" => {
            parse_codegen_option(next_str(iter, arg)?, parsed)?;
        }
        "-Z" => {
            parse_unstable_option(next_str(iter, "-Z")?, parsed)?;
        }
        "-O" => parsed.opt_level = Some("3".to_owned()),
        "-g" => parsed.debuginfo = Some("2".to_owned()),
        "--remap-path-prefix" => {
            apply_remap_path_prefix(next_str(iter, "--remap-path-prefix")?, parsed)?;
        }
        "--remap-path-scope" => {
            apply_remap_path_scope(next_str(iter, "--remap-path-scope")?, parsed);
        }
        "-L" => {
            parse_library_search(next_str(iter, "-L")?, parsed);
        }
        "-l" => {
            parse_link_lib(next_str(iter, "-l")?, parsed);
        }
        "--sysroot" => {
            let _ = next_os(iter, "--sysroot")?;
            parsed.uncacheable_flags.push("--sysroot".to_owned());
        }
        "-o" => {
            let _ = next_os(iter, "-o")?;
            parsed.uncacheable_flags.push("-o".to_owned());
        }
        "--print" => {
            let _ = next_str(iter, "--print")?;
            parsed.uncacheable_flags.push("--print".to_owned());
        }
        "--unpretty" => {
            let _ = next_str(iter, "--unpretty")?;
            parsed.uncacheable_flags.push("--unpretty".to_owned());
        }
        "--explain" => {
            let _ = next_str(iter, "--explain")?;
            parsed.uncacheable_flags.push("--explain".to_owned());
        }
        "--test" | "--pretty" | "--help" | "-h" | "--version" | "-V" | "-vV" | "-" => {
            parsed.uncacheable_flags.push(arg.to_owned());
        }
        _ => apply_attached_arg(arg, parsed)?,
    }
    Ok(())
}

/// Handle a flag carrying its value inline (`--flag=value` or `-Xvalue`), or
/// fail closed on any unrecognized flag or unexpected positional argument.
///
/// Every equals spelling shares the space spelling's handler so the two
/// forms can never drift: cargo emits the space forms, but rustc accepts
/// both and a unit passed with `=` would otherwise parse as restorable-in-
/// name-only — recognized by nothing downstream.
fn apply_attached_arg(arg: &str, parsed: &mut ParsedRustcArgs) -> Result<(), String> {
    if let Some(value) = arg.strip_prefix("--crate-name=") {
        apply_crate_name(value, parsed);
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--crate-type=") {
        apply_crate_types(value, parsed);
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--edition=") {
        apply_edition(value, parsed);
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--target=") {
        apply_target(value, parsed);
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--cfg=") {
        apply_cfg(value, parsed);
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--check-cfg=") {
        apply_check_cfg(value, parsed);
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--out-dir=") {
        parsed.out_dir = Some(PathBuf::from(value));
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--extern=") {
        return parse_extern_crate(OsString::from(value), parsed);
    }
    if let Some(value) = arg.strip_prefix("--emit=") {
        parse_emit_kinds(value, parsed);
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--json=") {
        parse_json_kinds(value, parsed);
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--error-format=") {
        parsed.error_format = Some(value.to_owned());
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--color=") {
        parsed.color = Some(value.to_owned());
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--diagnostic-width=") {
        parsed.diagnostic_width = Some(value.to_owned());
        return Ok(());
    }
    if apply_attached_lint_arg(arg, parsed) {
        return Ok(());
    }
    if let Some(value) = arg.strip_prefix("--remap-path-prefix=") {
        return apply_remap_path_prefix(value, parsed);
    }
    if let Some(value) = arg.strip_prefix("--remap-path-scope=") {
        apply_remap_path_scope(value, parsed);
        return Ok(());
    }
    if let Some(option) = arg.strip_prefix("--codegen=") {
        return parse_codegen_option(option, parsed);
    }
    if let Some(option) = arg.strip_prefix("-C") {
        return parse_codegen_option(option, parsed);
    }
    if let Some(option) = arg.strip_prefix("-Z") {
        return parse_unstable_option(option, parsed);
    }
    if let Some(option) = arg.strip_prefix("-L") {
        parse_library_search(option, parsed);
        return Ok(());
    }
    if let Some(option) = arg.strip_prefix("-l") {
        parse_link_lib(option, parsed);
        return Ok(());
    }
    for (prefix, label) in [
        ("--sysroot=", "--sysroot"),
        ("-o", "-o"),
        ("--print=", "--print"),
        ("--pretty=", "--pretty"),
        ("--unpretty=", "--unpretty"),
        ("--explain=", "--explain"),
    ] {
        if arg.starts_with(prefix) {
            parsed.uncacheable_flags.push(label.to_owned());
            return Ok(());
        }
    }
    if !arg.starts_with('-')
        && parsed.input_path.is_none()
        && Path::new(arg).extension().and_then(OsStr::to_str) == Some("rs")
    {
        parsed.input_path = Some(PathBuf::from(arg));
        return Ok(());
    }
    parsed.unrecognized_flags.push(arg.to_owned());
    Ok(())
}

fn apply_edition(value: &str, parsed: &mut ParsedRustcArgs) {
    parsed.edition = Some(value.to_owned());
}

fn apply_check_cfg(value: &str, parsed: &mut ParsedRustcArgs) {
    parsed.check_cfgs.push(value.to_owned());
}

fn apply_crate_name(value: &str, parsed: &mut ParsedRustcArgs) {
    value.clone_into(&mut parsed.crate_name);
}

/// Accumulate a `--crate-type` value. rustc takes the flag repeatedly and
/// unions the results, and cargo spells a multi-type lib target that way
/// (`--crate-type lib --crate-type cdylib`), so each occurrence extends the
/// list instead of replacing it: overwriting dropped every type but the last
/// from an identity the compile key is computed over.
fn apply_crate_types(value: &str, parsed: &mut ParsedRustcArgs) {
    for crate_type in value.split(',') {
        if !parsed.crate_types.iter().any(|seen| seen == crate_type) {
            parsed.crate_types.push(crate_type.to_owned());
        }
    }
}

fn apply_target(value: &str, parsed: &mut ParsedRustcArgs) {
    parsed.target = Some(value.to_owned());
}

fn apply_cfg(value: &str, parsed: &mut ParsedRustcArgs) {
    if let Some(feature) = parse_feature_cfg(value) {
        parsed.features.insert(feature);
    } else {
        parsed.cfgs.insert(value.to_owned());
        parsed.cfg_args.push(value.to_owned());
    }
}

pub(crate) fn dynamic_library_naming(target: &str) -> Result<(&'static str, &'static str), String> {
    let triple: Triple = target
        .parse()
        .map_err(|error| format!("parse target triple `{target}`: {error}"))?;
    match triple.binary_format {
        BinaryFormat::Elf => Ok(("lib", "so")),
        BinaryFormat::Macho => Ok(("lib", "dylib")),
        BinaryFormat::Coff => Ok(("", "dll")),
        BinaryFormat::Wasm => Ok(("", "wasm")),
        other => Err(format!(
            "unsupported binary format `{}` for dynamic library output",
            other.into_str()
        )),
    }
}

pub(crate) fn staticlib_naming(target: &str) -> Result<(&'static str, &'static str), String> {
    let triple: Triple = target
        .parse()
        .map_err(|error| format!("parse target triple `{target}`: {error}"))?;
    if triple.operating_system == OperatingSystem::Windows
        && triple.environment == Environment::Msvc
    {
        Ok(("", "lib"))
    } else {
        Ok(("lib", "a"))
    }
}

/// The suffix rustc gives an executable `target` compiles: `.exe` on
/// Windows, `.wasm` on a wasm triple, `.efi` on UEFI, none elsewhere.
fn executable_suffix(target: &str) -> Result<&'static str, String> {
    let triple: Triple = target
        .parse()
        .map_err(|error| format!("parse target triple `{target}`: {error}"))?;
    if matches!(
        triple.architecture,
        Architecture::Wasm32 | Architecture::Wasm64
    ) {
        return Ok(".wasm");
    }
    Ok(match triple.operating_system {
        OperatingSystem::Windows => ".exe",
        OperatingSystem::Uefi => ".efi",
        _ => "",
    })
}

/// The prefix of the virtual roots stow's wrappers map real paths to.
///
/// Those roots include `stow-ci://workspace`, `stow-ci://target` and
/// `stow-ci://build-output`. A
/// `--remap-path-prefix`
/// whose target is one of them is stow's determinism remap, not a choice
/// of the consumer: CI's rustflags and the consumer's wrapper both apply
/// it, with the `FROM` of their own machine, so it is part of what every
/// node is — identity-neutral by construction — and never enters the
/// key. Any other remap changes the paths embedded in the output.
pub const STOW_VIRTUAL_ROOT_PREFIX: &str = "stow-ci://";
/// Canonical virtual root for the workspace source tree.
pub const STOW_VIRTUAL_WORKSPACE: &str = "stow-ci://workspace";
/// Canonical virtual root for `$CARGO_HOME`.
pub const STOW_VIRTUAL_CARGO_HOME: &str = "stow-ci://cargo-home";
/// Canonical virtual root for `CARGO_TARGET_DIR`.
pub const STOW_VIRTUAL_TARGET: &str = "stow-ci://target";
/// Canonical virtual root for a distinct `build.build-dir`.
pub const STOW_VIRTUAL_BUILD_DIR: &str = "stow-ci://build-dir";
/// Canonical virtual root for `$RUSTUP_HOME`.
pub const STOW_VIRTUAL_RUSTUP: &str = "stow-ci://rustup";
/// Canonical virtual root for a unit's build-script `OUT_DIR`.
pub const STOW_VIRTUAL_BUILD_OUTPUT: &str = "stow-ci://build-output";

/// Give generated sources the same paths across Cargo invocation spellings.
/// Append after broader workspace and target mappings: rustc uses the last match.
pub fn remap_build_output(args: &mut Vec<OsString>, out_dir: Option<&std::ffi::OsStr>) {
    if let Some(out_dir) = out_dir {
        args.push(output_mapping(out_dir, STOW_VIRTUAL_BUILD_OUTPUT));
    }
}

/// Hide Cargo's unit hash in compiler object paths.
///
/// `CodeView` embeds the object path even when rustc's
/// metadata and extra filename are stable. Map the directory after
/// broader target remaps, separately from build-script generated sources.
#[must_use]
pub fn compiler_output_remap(out_dir: &Path) -> OsString {
    output_mapping(out_dir.as_os_str(), "stow-ci://compiler-output")
}

fn output_mapping(out_dir: &OsStr, virtual_root: &str) -> OsString {
    let mut mapping = OsString::from(REMAP_PATH_PREFIX);
    mapping.push(out_dir);
    mapping.push("=");
    mapping.push(virtual_root);
    mapping
}

const REMAP_PATH_PREFIX: &str = "--remap-path-prefix=";
const REMAP_PATH_SCOPE: &str = "--remap-path-scope=";

/// Record a `--remap-path-prefix FROM=TO`. rustc splits at the last `=`
/// and, when several remappings match a path, applies the last one, so
/// the options keep argv order in `extra_codegen`; an earlier repeat of
/// the same remapping is redundant (the later copy wins wherever it
/// would) and is dropped so spelling a remap twice keys like once.
fn apply_remap_path_prefix(value: &str, parsed: &mut ParsedRustcArgs) -> Result<(), String> {
    let Some((from, to)) = value.rsplit_once('=') else {
        return Err(format!(
            "invalid --remap-path-prefix `{value}`: expected FROM=TO"
        ));
    };
    if to.starts_with(STOW_VIRTUAL_ROOT_PREFIX) {
        parsed
            .virtual_path_remaps
            .push((from.to_owned(), to.to_owned()));
        return Ok(());
    }
    let option = format!("{REMAP_PATH_PREFIX}{value}");
    parsed.extra_codegen.retain(|seen| *seen != option);
    parsed.extra_codegen.push(option);
    Ok(())
}

/// Record a `--remap-path-scope`: which kinds of paths the remappings
/// apply to. A single setting, the last one wins.
fn apply_remap_path_scope(value: &str, parsed: &mut ParsedRustcArgs) {
    replace_codegen_setting(parsed, REMAP_PATH_SCOPE, value);
}

/// Set a single-valued option in `extra_codegen`, replacing an earlier
/// occurrence: rustc keeps the last value of such an option.
fn replace_codegen_setting(parsed: &mut ParsedRustcArgs, prefix: &str, value: &str) {
    parsed
        .extra_codegen
        .retain(|seen| !seen.starts_with(prefix));
    parsed.extra_codegen.push(format!("{prefix}{value}"));
}

fn parse_codegen_option(option: &str, parsed: &mut ParsedRustcArgs) -> Result<(), String> {
    let (key, value) = match option.split_once('=') {
        Some((key, value)) => (key, Some(value)),
        None => (option, None),
    };

    match (key, value) {
        // rustc reads a boolean option with no value as `yes`.
        ("debug-assertions", value) => parsed.debug_assertions = Some(parse_codegen_bool(value)?),
        ("overflow-checks", value) => parsed.overflow_checks = Some(parse_codegen_bool(value)?),
        ("embed-bitcode", value) => parsed.embed_bitcode = parse_codegen_bool(value)?,
        ("metadata", Some(value)) => {
            if parsed.c_metadata.is_none() {
                parsed.c_metadata = Some(value.to_owned());
            }
            parsed.c_metadata_values.push(value.to_owned());
        }
        ("extra-filename", Some(value)) => value.clone_into(&mut parsed.extra_filename),
        ("opt-level", Some(value)) => parsed.opt_level = Some(value.to_owned()),
        ("debuginfo", Some(value)) => parsed.debuginfo = Some(value.to_owned()),
        ("panic", Some(value)) => parsed.panic_strategy = Some(value.to_owned()),
        ("strip", Some(value)) => parsed.strip = Some(value.to_owned()),
        ("codegen-units", Some(value)) => {
            replace_codegen_setting(parsed, "-C codegen-units=", value);
        }
        ("split-debuginfo", Some(value)) => {
            replace_codegen_setting(parsed, SPLIT_DEBUGINFO_OPTION, value);
        }
        (_, Some(_)) if is_link_only_codegen_option(option) => {
            parsed.link_options.push(option.to_owned());
        }
        _ => {
            parsed.extra_codegen.push(format!("-C {option}"));
        }
    }

    Ok(())
}

const SPLIT_DEBUGINFO_OPTION: &str = "-C split-debuginfo=";

/// The `-C split-debuginfo` value cargo's dev profile gives `target`.
///
/// It is what each published node was built with: `unpacked` on Apple targets (cargo chooses it for the macOS dev
/// profile) and rustc's own default everywhere else, where cargo passes
/// nothing — `packed` on msvc, `off` otherwise.
#[must_use]
pub fn cargo_default_split_debuginfo(target: &str) -> &'static str {
    if target.contains("-apple-") {
        "unpacked"
    } else if target.ends_with("-msvc") {
        "packed"
    } else {
        "off"
    }
}

impl ParsedRustcArgs {
    /// The unit's `-C`/`-Z` options as its identity sees them: the argv
    /// options minus `-C split-debuginfo` when that is
    /// [`cargo_default_split_debuginfo`] for `target`. Any other value
    /// changes how debug info is laid out in the output, so it stays.
    ///
    /// `target` is the triple the unit is keyed under: its `--target`, or
    /// for a target-less unit the host triple the caller resolves (the
    /// runner host in CI, rustc's host in the CLI). This is the one place
    /// the rule is applied; every consumer of the options goes through it.
    #[must_use]
    pub fn extra_codegen_for(&self, target: &str) -> Vec<String> {
        let default = format!(
            "{SPLIT_DEBUGINFO_OPTION}{}",
            cargo_default_split_debuginfo(target)
        );
        let mut out: Vec<String> = self
            .extra_codegen
            .iter()
            .filter(|seen| **seen != default)
            .cloned()
            .collect();
        // `normalized_cache_profile` maps omitted `-C debuginfo` (rustc default 0)
        // to `debuginfo = 1` on published GHCR keys, so keep explicit level-1
        // debuginfo spellings on linked units distinct from omitted debuginfo
        // (and from each other) without moving existing GHCR keys.
        if self.emits_link() && !self.is_build_script() {
            match self.debuginfo.as_deref() {
                Some("1" | "limited") => out.push("-C debuginfo=1".to_owned()),
                Some("line-tables-only") => out.push("-C debuginfo=line-tables-only".to_owned()),
                Some("line-directives-only") => {
                    out.push("-C debuginfo=line-directives-only".to_owned());
                }
                _ => {}
            }
        }
        // Cargo passes a single `-C metadata=<unit-hash>`; additional
        // `-C metadata=` values also hash into SVH/symbol mangling and must
        // distinguish the compile key without overwriting the primary value.
        for extra in self.c_metadata_values.iter().skip(1) {
            out.push(format!("-C metadata={extra}"));
        }
        out
    }
}

impl ParsedRustcArgs {
    /// Whether this invocation carries a non-empty virtual `--remap-path-prefix`
    /// targeting `virtual_root` (e.g. [`STOW_VIRTUAL_WORKSPACE`]).
    #[must_use]
    pub fn has_virtual_remap(&self, virtual_root: &str) -> bool {
        self.virtual_path_remaps
            .iter()
            .any(|(from, to)| !from.is_empty() && to == virtual_root)
    }

    /// Whether this invocation still carries an unresolved `-C target-cpu=native`
    /// flag that would make its output host-CPU-dependent.
    #[must_use]
    pub fn has_unresolved_native_target_cpu(&self) -> bool {
        self.extra_codegen
            .iter()
            .any(|option| option == "-C target-cpu=native")
    }

    /// Whether this invocation carried complete deterministic `--remap-path-prefix`
    /// coverage for remote-bucket portability (`stow#1881`): workspace, cargo home,
    /// target directory, `$RUSTUP_HOME` (when `require_rustup` is `true`),
    /// build-script `OUT_DIR` (when present), and no unresolved `-C target-cpu=native`.
    #[must_use]
    pub fn has_complete_bucket_remaps(&self, require_rustup: bool) -> bool {
        if self.has_unresolved_native_target_cpu() {
            return false;
        }
        if !self.has_virtual_remap(STOW_VIRTUAL_WORKSPACE)
            || !self.has_virtual_remap(STOW_VIRTUAL_CARGO_HOME)
            || !self.has_virtual_remap(STOW_VIRTUAL_TARGET)
        {
            return false;
        }
        if require_rustup && !self.has_virtual_remap(STOW_VIRTUAL_RUSTUP) {
            return false;
        }
        if self.build_script_out_dir.is_some() && !self.has_virtual_remap(STOW_VIRTUAL_BUILD_OUTPUT)
        {
            return false;
        }
        true
    }

    /// Drop `-C prefer-dynamic` from a unit it cannot affect. Cargo adds it
    /// to every proc-macro itself (a proc-macro is a dylib the compiler
    /// loads, and the crate type is already in the key); it has no effect
    /// on an rlib or staticlib, which rustc does not link. For a `dylib`,
    /// `cdylib` or `bin` it decides how std is linked, so there it stays
    /// in `extra_codegen`; cargo never passes it for those, so a unit
    /// carrying it was configured by the consumer.
    fn drop_inert_prefer_dynamic(&mut self) {
        let links_std = self
            .crate_types
            .iter()
            .any(|kind| matches!(kind.as_str(), "dylib" | "cdylib" | "bin"));
        if !links_std {
            self.extra_codegen
                .retain(|seen| seen != "-C prefer-dynamic");
        }
    }
}

/// A `-C` boolean as rustc reads it: no value means `yes`.
fn parse_codegen_bool(value: Option<&str>) -> Result<bool, String> {
    value.map_or(Ok(true), parse_bool)
}

/// `-C` options that steer only the final link step.
///
/// They change nothing an rlib contains, because rustc never invokes a
/// linker for a unit that does not produce a linked artifact. Mold, lld and
/// alternate link drivers reach a build through exactly these flags, so
/// treating them as unmodelled codegen made a mold-configured build serve
/// nothing at all and recompile its whole dependency graph.
///
/// Inert is not the same as harmless, though: what these options mean
/// depends on whether the unit reaches the linker, which this function
/// cannot see. [`ParsedRustcArgs::link_options_reach_the_linker`] makes
/// that call.
/// Normalize link-steering `-C` options by rustc's own semantics.
///
/// `link-arg` and `link-args` accumulate, so they keep their argv order
/// (the linker sees them in that order). `linker`, `linker-flavor` and
/// `link-self-contained` are single settings where the last occurrence
/// wins, so only that value is kept, listed after the link arguments and
/// sorted by its `key=value` text. Two spellings that link the same way
/// normalize to the same list, and a list with at most one link argument
/// and no repeated setting is exactly what the sorted set it replaces
/// serialized to.
#[must_use]
pub fn canonical_link_options(raw: &[String]) -> Vec<String> {
    let mut accumulated = Vec::new();
    let mut settings: BTreeMap<&str, &str> = BTreeMap::new();
    for option in raw {
        let key = option
            .split_once('=')
            .map_or(option.as_str(), |(key, _)| key);
        if matches!(key, "link-arg" | "link-args") {
            accumulated.push(option.clone());
        } else {
            settings.insert(key, option);
        }
    }
    let mut settings = settings
        .into_values()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    settings.sort();
    accumulated.extend(settings);
    accumulated
}

fn is_link_only_codegen_option(option: &str) -> bool {
    let key = option.split_once('=').map_or(option, |(key, _)| key);
    matches!(
        key,
        "linker" | "linker-flavor" | "link-arg" | "link-args" | "link-self-contained"
    )
}

/// Handle a `-Z` option. `embed-metadata` is the flag nightly cargo emits on
/// every unit and is modeled as compile identity; every other `-Z` option
/// joins the normalized extra-codegen set the compile key folds.
fn parse_unstable_option(option: &str, parsed: &mut ParsedRustcArgs) -> Result<(), String> {
    match option.split_once('=') {
        Some(("embed-metadata", value)) => {
            parsed.embed_metadata = Some(parse_bool(value)?);
        }
        _ => {
            parsed.extra_codegen.push(format!("-Z {option}"));
        }
    }
    Ok(())
}

fn parse_library_search(option: &str, parsed: &mut ParsedRustcArgs) {
    if let Some((kind, path)) = option.split_once('=') {
        match kind {
            "native" => {
                let dir = PathBuf::from(path);
                parsed.native_search_paths.push(dir.clone());
                parsed.native_link_search_dirs.push(dir);
            }
            "all" => {
                parsed.library_search_paths.push(option.to_owned());
                parsed.native_link_search_dirs.push(PathBuf::from(path));
            }
            "dependency" | "crate" | "framework" => {
                parsed.library_search_paths.push(option.to_owned());
            }
            _ => parsed.unrecognized_flags.push(format!("-L{option}")),
        }
    } else {
        parsed.library_search_paths.push(option.to_owned());
        parsed.native_link_search_dirs.push(PathBuf::from(option));
    }
}

/// Parsed `-l static…` archive lookup parameters (`stow#1880`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledStaticLibSpec<'a> {
    /// Library name as searched on disk (the `RENAME` side of `NAME:RENAME`
    /// when renamed, else `NAME`).
    pub disk_name: &'a str,
    /// Whether `+verbatim` is enabled (exact filename on disk without platform
    /// `lib*.a` / `*.lib` decoration).
    pub verbatim: bool,
}

/// Parse one bundled `-l static…` specification into its on-disk archive name
/// and `+verbatim` modifier (`stow#1880`).
#[must_use]
pub fn parse_bundled_static_lib_spec(spec: &str) -> Option<BundledStaticLibSpec<'_>> {
    let (kind_and_mods, name_and_rename) = spec.split_once('=')?;
    let (kind, modifiers) = match kind_and_mods.split_once(':') {
        Some((kind, mods)) => (kind, Some(mods)),
        None => (kind_and_mods, None),
    };
    if kind != "static" {
        return None;
    }
    let mut bundle = true;
    let mut verbatim = false;
    if let Some(modifiers) = modifiers {
        for modifier in modifiers.split(',') {
            match modifier {
                "+bundle" => bundle = true,
                "-bundle" => bundle = false,
                "+verbatim" => verbatim = true,
                "-verbatim" => verbatim = false,
                _ => {}
            }
        }
    }
    if !bundle {
        return None;
    }
    let disk_name = if let Some((logical, renamed)) = name_and_rename.split_once(':') {
        if logical.is_empty() || renamed.is_empty() {
            return None;
        }
        renamed
    } else {
        if name_and_rename.is_empty() {
            return None;
        }
        name_and_rename
    };
    Some(BundledStaticLibSpec {
        disk_name,
        verbatim,
    })
}

fn parse_link_lib(option: &str, parsed: &mut ParsedRustcArgs) {
    parsed.link_libs.push(option.to_owned());
    if is_bundled_static_link_lib(option) {
        parsed.bundled_static_libs.push(option.to_owned());
    }
}

fn is_bundled_static_link_lib(spec: &str) -> bool {
    let Some((kind_and_mods, _name)) = spec.split_once('=') else {
        return false;
    };
    let (kind, modifiers) = match kind_and_mods.split_once(':') {
        Some((kind, mods)) => (kind, Some(mods)),
        None => (kind_and_mods, None),
    };
    if kind != "static" {
        return false;
    }
    let mut bundle = true;
    if let Some(modifiers) = modifiers {
        for modifier in modifiers.split(',') {
            match modifier {
                "+bundle" => bundle = true,
                "-bundle" => bundle = false,
                _ => {}
            }
        }
    }
    bundle
}

fn parse_extern_crate(arg: OsString, parsed: &mut ParsedRustcArgs) -> Result<(), String> {
    let arg = arg.into_string().map_err(|value| {
        format!(
            "rustc --extern argument is not valid UTF-8: {}",
            value.display()
        )
    })?;
    if let Some((spec, path)) = arg.split_once('=') {
        let crate_name = match spec.split_once(':') {
            Some((options, name)) => {
                let valid_options = !options.is_empty()
                    && options
                        .split(',')
                        .all(|opt| matches!(opt, "force" | "noprelude" | "priv" | "nounused"));
                if !valid_options {
                    parsed.unrecognized_flags.push(format!("--extern={arg}"));
                    return Ok(());
                }
                name
            }
            None => spec,
        };
        if crate_name.is_empty() || path.is_empty() {
            return Err(format!("invalid rustc --extern argument: {arg}"));
        }
        parsed.extern_crates.push(ParsedExternCrate {
            crate_name: crate_name.to_owned(),
            path: PathBuf::from(path),
        });
        parsed.extern_crates.sort_by(|left, right| {
            left.crate_name
                .cmp(&right.crate_name)
                .then(left.path.cmp(&right.path))
        });
        return Ok(());
    }
    // Cargo passes bare `--extern proc_macro` for every proc-macro crate to
    // resolve the built-in sysroot `proc_macro`. Any other bare `--extern`
    // resolves implicitly via `-L` search paths and cannot be keyed safely.
    if arg == "proc_macro" {
        parsed.extern_proc_macro = true;
        return Ok(());
    }
    if arg.is_empty() {
        return Err("invalid rustc --extern argument: empty value".to_owned());
    }
    parsed.bare_externs.push(arg);
    Ok(())
}

fn parse_emit_kinds(value: &str, parsed: &mut ParsedRustcArgs) {
    if value.is_empty() {
        parsed.emit.insert(String::new());
        return;
    }
    parsed.emit.extend(value.split(',').map(str::to_owned));
}

fn parse_json_kinds(value: &str, parsed: &mut ParsedRustcArgs) {
    parsed.json.extend(
        value
            .split(',')
            .filter(|json| !json.is_empty())
            .map(str::to_owned),
    );
}

fn apply_attached_lint_arg(arg: &str, parsed: &mut ParsedRustcArgs) -> bool {
    if let Some(value) = arg.strip_prefix("--cap-lints=") {
        apply_cap_lints(value, parsed);
        return true;
    }
    for (prefix, canonical) in [
        ("--allow=", "-A"),
        ("--warn=", "-W"),
        ("--deny=", "-D"),
        ("--forbid=", "-F"),
        ("--force-warn=", "--force-warn"),
    ] {
        if let Some(value) = arg.strip_prefix(prefix) {
            apply_lint_flag(canonical, value, parsed);
            return true;
        }
    }
    if !arg.starts_with("--") {
        for flag in ["-A", "-W", "-D", "-F"] {
            if let Some(value) = arg.strip_prefix(flag) {
                apply_lint_flag(flag, value, parsed);
                return true;
            }
        }
    }
    false
}

fn apply_cap_lints(value: &str, parsed: &mut ParsedRustcArgs) {
    parsed.cap_lints.push(value.to_owned());
    parsed
        .unused_externs_lint_flags
        .push(format!("--cap-lints={value}"));
}

fn apply_lint_flag(flag: &str, raw_lint: &str, parsed: &mut ParsedRustcArgs) {
    let canonical = canonical_rustc_lint(raw_lint);
    parsed.lint_flags.push((flag.to_owned(), canonical.clone()));
    if matches!(canonical.as_str(), "unused_crate_dependencies" | "warnings") {
        parsed
            .unused_externs_lint_flags
            .push(format!("{flag}={canonical}"));
    }
}

fn parse_bool(value: &str) -> Result<bool, String> {
    match value {
        "yes" | "y" | "true" | "on" => Ok(true),
        "no" | "n" | "false" | "off" => Ok(false),
        _ => Err(format!("invalid boolean rustc codegen value: {value}")),
    }
}

/// The feature name of a `feature="…"` cfg value; `None` for every other
/// cfg. The one reading of a cfg value, shared by the argv parser and the
/// build-script directive reader so both sort a cfg the same way.
#[must_use]
pub fn parse_feature_cfg(cfg: &str) -> Option<String> {
    let feature = cfg.strip_prefix("feature=\"")?;
    let feature = feature.strip_suffix('"')?;
    Some(feature.to_owned())
}

fn parse_debuginfo_level(value: Option<&str>) -> Result<u32, String> {
    match value {
        None | Some("none") => Ok(0),
        Some("line-directives-only" | "line-tables-only" | "limited") => Ok(1),
        Some("full") => Ok(2),
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|error| format!("invalid debuginfo rustc codegen value `{raw}`: {error}")),
    }
}

fn parse_strip_level(value: Option<&str>) -> Result<StripLevel, String> {
    match value.unwrap_or("none") {
        "none" => Ok(StripLevel::None),
        "debuginfo" => Ok(StripLevel::Debuginfo),
        "symbols" => Ok(StripLevel::Symbols),
        other => Err(format!("invalid strip rustc codegen value `{other}`")),
    }
}

fn parse_panic_strategy(value: Option<&str>) -> Result<PanicStrategy, String> {
    match value.unwrap_or("unwind") {
        "unwind" => Ok(PanicStrategy::Unwind),
        "abort" => Ok(PanicStrategy::Abort),
        raw => Err(format!("invalid panic rustc codegen value: {raw}")),
    }
}

fn next_os<'a>(
    iter: &mut impl Iterator<Item = &'a OsString>,
    flag: &str,
) -> Result<&'a OsString, String> {
    iter.next()
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn next_str<'a>(
    iter: &mut impl Iterator<Item = &'a OsString>,
    flag: &str,
) -> Result<&'a str, String> {
    next_os(iter, flag)?
        .to_str()
        .ok_or_else(|| format!("value after {flag} is not valid UTF-8"))
}

/// Whether `crate_name` has the `build_script_<stem>` shape Cargo gives a
/// `custom-build` target (`build-script-<stem>` from `package.build`).
#[must_use]
pub(crate) fn is_build_script_crate_name(crate_name: &str) -> bool {
    crate_name
        .strip_prefix("build_script_")
        .is_some_and(|stem| !stem.is_empty())
}

#[cfg(test)]
mod tests {
    #[test]
    fn debug_archives_do_not_record_the_cargo_unit_directory() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("unit.rs");
        std::fs::write(&source, "pub fn unit() -> i32 { 3 }").unwrap();
        let compile = |hash: &str| {
            let out = root
                .path()
                .join("build")
                .join("unit")
                .join(hash)
                .join("out");
            std::fs::create_dir_all(&out).unwrap();
            let result = std::process::Command::new("rustc")
                .arg(&source)
                .args([
                    "--crate-type=rlib",
                    "--emit=link,metadata",
                    "-g",
                    "--out-dir",
                ])
                .arg(&out)
                .arg(super::output_mapping(
                    root.path().as_os_str(),
                    super::STOW_VIRTUAL_TARGET,
                ))
                .arg(super::compiler_output_remap(&out))
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let archive = std::fs::read(out.join("libunit.rlib")).unwrap();
            assert!(!archive.windows(hash.len()).any(|w| w == hash.as_bytes()));
            blake3::hash(&archive)
        };
        assert_eq!(compile("0e753e772d473373"), compile("2970197bc9f37b90"));
    }

    #[test]
    fn generated_source_remap_follows_broader_target_remaps() {
        let mut args = vec![std::ffi::OsString::from(
            "--remap-path-prefix=/target=stow-ci://target",
        )];
        super::remap_build_output(&mut args, None);
        assert_eq!(args.len(), 1);
        super::remap_build_output(
            &mut args,
            Some(std::ffi::OsStr::new("/target/build/unit/out")),
        );
        assert_eq!(
            args.last().expect("generated source remap"),
            "--remap-path-prefix=/target/build/unit/out=stow-ci://build-output"
        );
    }

    /// The dep-info rustc writes: `env-dep` lines are `# env-dep:NAME` for
    /// a variable that was unset and `# env-dep:NAME=value` otherwise.
    #[test]
    fn dep_info_reports_a_manifest_dir_read() {
        let read = "build.o: build.rs\n\nbuild.rs:\n# env-dep:CARGO_MANIFEST_DIR=/home/runner/itoa-1.0.0\n# env-dep:OUT_DIR\n";
        assert!(super::dep_info_reads_manifest_dir(read));
        assert!(super::dep_info_reads_manifest_dir(
            "# env-dep:CARGO_MANIFEST_DIR\n"
        ));
        let other = "build.o: build.rs\n\n# env-dep:CARGO_PKG_VERSION=1.0.0\n# env-dep:CARGO_MANIFEST_DIR_X=1\n";
        assert!(!super::dep_info_reads_manifest_dir(other));
        assert!(!super::dep_info_reads_manifest_dir("build.o: build.rs\n"));
    }

    #[test]
    fn parse_and_format_dep_info_env_deps_round_trip() {
        let dep_info = "\
libfoo.d: src/lib.rs\n\
\n\
src/lib.rs:\n\
# env-dep:STOW_UNSET\n\
# env-dep:STOW_EMPTY=\n\
# env-dep:STOW_EQ=a=b=c\n\
# env-dep:STOW_SPACE=a b # c\n\
# env-dep:STOW_ESCAPED=line1\\nline2\\r\\n\\\\end\n\
# env-dep:STOW_UNSET\r\n";

        let parsed = super::parse_dep_info_env_deps(dep_info);
        assert_eq!(
            parsed,
            vec![
                super::EnvDep {
                    name: "STOW_EMPTY".to_owned(),
                    value: Some(String::new()),
                },
                super::EnvDep {
                    name: "STOW_EQ".to_owned(),
                    value: Some("a=b=c".to_owned()),
                },
                super::EnvDep {
                    name: "STOW_ESCAPED".to_owned(),
                    value: Some("line1\nline2\r\n\\end".to_owned()),
                },
                super::EnvDep {
                    name: "STOW_SPACE".to_owned(),
                    value: Some("a b # c".to_owned()),
                },
                super::EnvDep {
                    name: "STOW_UNSET".to_owned(),
                    value: None,
                },
            ]
        );

        let formatted = parsed
            .iter()
            .map(super::format_dep_info_env_dep)
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(super::parse_dep_info_env_deps(&formatted), parsed);
    }

    #[test]
    fn parse_tracked_env_deps_preserves_unset_out_dir_and_filters_set_out_dir() {
        let dep_info = "\
libfoo.d: src/lib.rs\n\
# env-dep:OUT_DIR\n\
# env-dep:CARGO_PKG_VERSION=1.0.0\n";
        assert_eq!(
            super::parse_tracked_env_deps(dep_info),
            vec![
                super::EnvDep {
                    name: "CARGO_PKG_VERSION".to_owned(),
                    value: Some("1.0.0".to_owned()),
                },
                super::EnvDep {
                    name: "OUT_DIR".to_owned(),
                    value: None,
                },
            ]
        );

        let set_out_dir = "\
libfoo.d: src/lib.rs\n\
# env-dep:OUT_DIR=/tmp/build/out\n\
# env-dep:GEN_FILE=/tmp/build/out/gen.rs\n";
        assert_eq!(
            super::parse_tracked_env_deps_with_out_dir(
                set_out_dir,
                Some(std::path::Path::new("/tmp/build/out")),
            ),
            vec![super::EnvDep {
                name: "GEN_FILE".to_owned(),
                value: Some("$OUT_DIR/gen.rs".to_owned()),
            }]
        );
    }

    #[test]
    fn bucket_portability_allows_only_cargo_package_metadata_env_deps() {
        let portable = vec![
            super::EnvDep {
                name: "CARGO_CRATE_NAME".to_owned(),
                value: Some("demo".to_owned()),
            },
            super::EnvDep {
                name: "CARGO_PKG_VERSION".to_owned(),
                value: Some("1.0.0".to_owned()),
            },
        ];
        assert!(super::env_deps_are_bucket_portable(&[]));
        assert!(super::env_deps_are_bucket_portable(&portable));

        for non_portable in ["CARGO_MANIFEST_DIR", "STOW_REPRO_PORT", "API_KEY"] {
            let deps = vec![super::EnvDep {
                name: non_portable.to_owned(),
                value: Some("v".to_owned()),
            }];
            assert!(
                !super::env_deps_are_bucket_portable(&deps),
                "{non_portable} must not be bucket-portable"
            );
        }
    }

    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use super::{
        ParsedRustcArgs, UncachedReason, UnitClass, UnusedExternsRequest,
        is_artifact_notification_json_line, strip_artifact_notification_lines,
    };
    use crate::platform::StripLevel;

    fn args(parts: &[&str]) -> Vec<std::ffi::OsString> {
        parts.iter().map(std::ffi::OsString::from).collect()
    }

    /// A crates.io source for classification assertions — the source
    /// detection itself lives in the wrapper, which owns the filesystem
    /// probes.
    fn test_source() -> crate::public_cache::UnitSource {
        crate::public_cache::UnitSource::CratesIo {
            package: "itoa".to_owned(),
            version: "1.0.0".to_owned(),
        }
    }

    /// rustc's own defaults for the check flags: debug assertions are on
    /// only at `opt-level=0`, overflow checks follow debug assertions,
    /// and an explicit flag wins over either default (stow#1047).
    #[test]
    fn profile_defaults_follow_rustc_not_cargos_debug_profile() {
        let profile = |codegen: &[&str]| {
            let mut parts = vec!["--crate-name", "itoa"];
            parts.extend_from_slice(codegen);
            ParsedRustcArgs::parse(&args(&parts))
                .expect("parse")
                .profile()
                .expect("profile")
        };
        let bare = profile(&[]);
        assert_eq!(bare.opt_level, "0");
        assert!(bare.debug_assertions && bare.overflow_checks, "{bare:?}");
        let optimized = profile(&["-C", "opt-level=3"]);
        assert!(
            !optimized.debug_assertions && !optimized.overflow_checks,
            "{optimized:?}"
        );
        let size = profile(&["-C", "opt-level=s"]);
        assert!(!size.debug_assertions && !size.overflow_checks, "{size:?}");
        let asserted = profile(&["-C", "opt-level=3", "-C", "debug-assertions=yes"]);
        assert!(
            asserted.debug_assertions && asserted.overflow_checks,
            "overflow checks follow debug assertions: {asserted:?}"
        );
        let overflow_only = profile(&["-C", "opt-level=3", "-C", "overflow-checks=yes"]);
        assert!(
            !overflow_only.debug_assertions && overflow_only.overflow_checks,
            "{overflow_only:?}"
        );
        let unchecked = profile(&["-C", "overflow-checks=no"]);
        assert!(
            unchecked.debug_assertions && !unchecked.overflow_checks,
            "{unchecked:?}"
        );
    }

    /// `link-arg` accumulates in argv order while `linker`,
    /// `linker-flavor` and `link-self-contained` are last-wins settings,
    /// listed after the arguments (stow#1047). One argument plus a linker
    /// keeps the order the sorted set it replaces serialized to, which is
    /// what keeps every published linking key (cross `linker=` with the
    /// pinned mold argument) unchanged.
    #[test]
    fn link_options_follow_rustc_accumulate_and_last_wins_semantics() {
        let link_options = |options: &[&str]| {
            let mut invocation = vec!["--crate-name", "derive", "--crate-type", "proc-macro"];
            for option in options {
                invocation.extend(["-C", option]);
            }
            ParsedRustcArgs::parse(&args(&invocation))
                .expect("parse")
                .link_options_reaching_the_linker()
        };
        assert_eq!(
            link_options(&["link-arg=-b", "link-arg=-a"]),
            ["link-arg=-b", "link-arg=-a"]
        );
        // Cargo's cross-target `-C linker=` comes first and the pinned
        // mold argument last; the published serialization has the
        // argument first.
        assert_eq!(
            link_options(&["linker=aarch64-linux-gnu-gcc", "link-arg=-fuse-ld=mold"]),
            ["link-arg=-fuse-ld=mold", "linker=aarch64-linux-gnu-gcc"]
        );
        assert_eq!(
            link_options(&["link-arg=-fuse-ld=mold", "linker=aarch64-linux-gnu-gcc"]),
            ["link-arg=-fuse-ld=mold", "linker=aarch64-linux-gnu-gcc"]
        );
        assert_eq!(
            link_options(&["linker=gcc", "linker=clang", "linker-flavor=gcc"]),
            ["linker-flavor=gcc", "linker=clang"]
        );
    }

    /// Whether the invocation classifies as a keyed unit.
    fn keyed(parsed: &ParsedRustcArgs) -> bool {
        matches!(
            parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
            UnitClass::Keyed { .. }
        )
    }

    #[test]
    fn unordered_font_generation_is_specific_to_one_release_on_every_platform() {
        for target in [
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-unknown-linux-gnu",
        ] {
            check_generated_library(target, "font-awesome-as-a-crate", "0.3.1", "[]");
            for name in ["font-awesome-as-a-crate", "font_awesome_as_a_crate"] {
                for version in ["0.3.0", "0.3.1", "0.4.0"] {
                    assert_eq!(
                        super::stored_library_cache_exclusion(name, version, "[]", target)
                            .unwrap()
                            .is_some(),
                        version == "0.3.1"
                    );
                }
            }
        }
    }

    #[test]
    fn generated_input_exclusions_match_only_the_observed_library_configurations() {
        let linux = "aarch64-unknown-linux-gnu";
        let mac = "aarch64-apple-darwin";
        for (target, package, version, features) in [
            (linux, "opusic-sys", "0.7.7", r#"["bundled","default"]"#),
            (
                linux,
                "tikv-jemalloc-sys",
                "0.5.4+5.3.0-patched",
                r#"["background_threads_runtime_support","default","unprefixed_malloc_on_supported_platforms"]"#,
            ),
            (
                linux,
                "tikv-jemalloc-sys",
                "0.5.4+5.3.0-patched",
                r#"["background_threads_runtime_support"]"#,
            ),
            (
                linux,
                "tikv-jemalloc-sys",
                "0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7",
                r#"["background_threads_runtime_support","default","stats"]"#,
            ),
            (
                linux,
                "tikv-jemalloc-sys",
                "0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7",
                r#"["background_threads_runtime_support"]"#,
            ),
            (
                linux,
                "tikv-jemalloc-sys",
                "0.7.1+5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8",
                r#"["background_threads","background_threads_runtime_support","default","profiling","stats","unprefixed_malloc_on_supported_platforms"]"#,
            ),
            (
                linux,
                "tikv-jemalloc-sys",
                "0.7.1+5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8",
                r#"["background_threads_runtime_support"]"#,
            ),
            (linux, "minify-html-common", "0.0.3", "[]"),
            (linux, "libssh2-sys", "0.3.3", "[]"),
            (linux, "libssh2-sys", "0.3.4", "[]"),
            (linux, "libgit2-sys", "0.13.5+1.4.5", r#"["vendored"]"#),
            (
                linux,
                "curl-sys",
                "0.4.91+curl-8.22.0",
                r#"["ssl","openssl-sys"]"#,
            ),
            (mac, "libffi-sys", "4.2.2", r#"["std"]"#),
            (mac, "libnghttp2-sys", "0.1.13+1.68.1", "[]"),
            (
                mac,
                "tikv-jemalloc-sys",
                "0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7",
                r#"["background_threads_runtime_support"]"#,
            ),
        ] {
            check_generated_library(target, package, version, features);
        }
    }

    fn check_generated_library(target: &str, package: &str, version: &str, features: &str) {
        let excluded = |name: &str, v: &str, flags: &str, platform: &str| {
            super::stored_library_cache_exclusion(name, v, flags, platform)
                .unwrap()
                .is_some()
        };
        let name = crate::public_cache::canonical_crate_name(package);
        assert!(excluded(package, version, features, target));
        assert!(excluded(&name, version, features, target));
        if package != "font-awesome-as-a-crate" {
            let mac = "aarch64-apple-darwin";
            let linux = "aarch64-unknown-linux-gnu";
            assert!(!excluded(
                package,
                version,
                features,
                "x86_64-unknown-linux-gnu"
            ));
            let shared_platforms = package == "tikv-jemalloc-sys"
                && version.starts_with("0.6.1+")
                && features == r#"["background_threads_runtime_support"]"#;
            assert_eq!(
                excluded(
                    package,
                    version,
                    features,
                    if target == mac { linux } else { mac }
                ),
                shared_platforms
            );
        }
        let mut changed = semver::Version::parse(version).unwrap();
        changed.build = semver::BuildMetadata::new("other").unwrap();
        assert!(!excluded(package, &changed.to_string(), features, target));
        let mut parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            &name,
            "--crate-type",
            "rlib",
            "-C",
            "metadata=0102030405060708",
            "--out-dir",
            "target/debug/deps",
            "src/lib.rs",
        ]))
        .unwrap();
        parsed.features = serde_json::from_str(features).unwrap();
        let class = |unit: &ParsedRustcArgs| {
            unit.unit_class(
                Ok(crate::public_cache::UnitSource::CratesIo {
                    package: package.into(),
                    version: version.into(),
                }),
                false,
                target,
            )
        };
        assert_eq!(
            class(&parsed),
            UnitClass::Uncached(UncachedReason::UnshareableGeneratedInputs)
        );
        let mut script = parsed.clone();
        script.crate_name = "build_script_build".into();
        script.crate_types = vec!["bin".into()];
        assert!(matches!(class(&script), UnitClass::Keyed { .. }));
        parsed.features.insert("extra".to_owned());
        assert!(matches!(class(&parsed), UnitClass::Keyed { .. }));
        assert!(!excluded(
            package,
            version,
            &serde_json::to_string(&parsed.features).unwrap(),
            target
        ));
    }

    fn capture_excluded(
        unit: super::LibraryBuild<'_>,
        name: &str,
        version: &str,
        flags: &str,
    ) -> bool {
        let stored = unit.stored_exclusion(name, version, flags).unwrap();
        let parsed = unit.exclusion(
            name,
            &semver::Version::parse(version).unwrap(),
            &serde_json::from_str::<Vec<String>>(flags).unwrap(),
        );
        assert_eq!(stored, parsed);
        stored.is_some()
    }

    #[test]
    fn native_capture_variants_preserve_other_roles_profiles_and_compilers() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile::{Dev, Release};

        let host = LibraryBuild {
            rustc_version: "1.100.1",
            target: LibraryBuild::WIN_X64,
            profile: Dev,
            host_side: true,
        };
        let conflict = |unit| capture_excluded(unit, "cdivsufsort", "2.0.0", "[]");
        assert!(conflict(host));
        assert!(!conflict(LibraryBuild {
            host_side: false,
            ..host
        }));
        assert!(!conflict(LibraryBuild {
            profile: Release,
            ..host
        }));
        assert!(!conflict(LibraryBuild {
            rustc_version: "1.101.0",
            ..host
        }));
        assert!(!capture_excluded(host, "cdivsufsort", "2.0.1", "[]"));

        let arm = LibraryBuild {
            target: LibraryBuild::WIN_ARM64,
            host_side: false,
            ..host
        };
        assert!(capture_excluded(
            arm,
            "blake3",
            "1.8.9",
            r#"["std","mmap","serde","rayon","default"]"#
        ));
        assert!(!capture_excluded(
            arm,
            "blake3",
            "1.8.9",
            r#"["default","mmap","pure","rayon","serde","std"]"#
        ));

        let windows = LibraryBuild {
            host_side: false,
            ..host
        };
        assert!(!capture_excluded(windows, "blake3", "1.8.9", r#"["pure"]"#));
        assert!(capture_excluded(host, "blst", "0.3.17", r#"["default"]"#));
        assert!(!capture_excluded(
            host,
            "blst",
            "0.3.17",
            r#"["default","std"]"#
        ));
        let simulator = LibraryBuild {
            target: "aarch64-apple-ios-sim",
            profile: Release,
            ..arm
        };
        let rejected = |unit| {
            capture_excluded(
                unit,
                "tikv-jemalloc-sys",
                "0.7.1+5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8",
                r#"["unprefixed_malloc_on_supported_platforms"]"#,
            )
        };
        assert!(rejected(simulator));
        assert!(!rejected(LibraryBuild {
            target: "aarch64-apple-ios",
            ..simulator
        }));
    }

    fn check_native_conflict(
        unit: super::LibraryBuild<'_>,
        name: &str,
        version: &str,
        flags: &str,
    ) {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile::{Dev, Release};
        let profile = unit.profile;
        let excluded = |u, f| capture_excluded(u, name, version, f);
        assert!(excluded(unit, flags), "{name} {flags}");
        assert!(!excluded(unit, r#"["std","default"]"#));
        assert!(!excluded(
            LibraryBuild {
                rustc_version: "1.101.0",
                ..unit
            },
            flags
        ));
        let both_profiles = unit.target == LibraryBuild::WIN_X64
            && matches!(
                name,
                "aws-lc-sys" | "liblzma-sys" | "lmdb-master-sys" | "libsqlite3-sys"
            );
        assert_eq!(
            excluded(
                LibraryBuild {
                    profile: if profile == Dev { Release } else { Dev },
                    ..unit
                },
                flags
            ),
            both_profiles,
            "{unit:?} {name} {flags}"
        );
    }
    #[test]
    fn arm_capture_scope() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile::{Dev, Release};
        for (target, profile, name, version, flags) in [
            (
                "aarch64-apple-ios",
                Dev,
                "knf-rs-sys",
                "0.3.2",
                r#"["default"]"#,
            ),
            ("aarch64-apple-ios", Dev, "libnghttp2", "1.68.0", "[]"),
            (
                LibraryBuild::WIN_ARM64,
                Release,
                "lmdb-master-sys",
                "0.2.6",
                r#"["default"]"#,
            ),
            (
                "aarch64-unknown-linux-gnu",
                Release,
                "pq-sys",
                "0.7.10",
                r#"["pkg-config","default"]"#,
            ),
            (
                "aarch64-unknown-linux-gnu",
                Release,
                "liblzma-sys",
                "0.4.9",
                r#"["bindgen"]"#,
            ),
            (
                "aarch64-unknown-linux-gnu",
                Release,
                "libz-sys",
                "1.1.33",
                r#"["cmake","libc","zlib-ng"]"#,
            ),
        ] {
            let unit = LibraryBuild {
                rustc_version: "1.100.1",
                target,
                profile,
                host_side: false,
            };
            check_native_conflict(unit, name, version, flags);
            let host = LibraryBuild {
                host_side: true,
                ..unit
            };
            if name == "libz-sys" {
                check_native_conflict(host, name, version, flags);
            } else {
                assert!(!capture_excluded(host, name, version, flags));
            }
        }
    }

    #[test]
    fn simulator_bindings_require_the_observed_dev_configuration() {
        use super::LibraryBuild;
        let unit = LibraryBuild {
            target: "aarch64-apple-ios-sim",
            rustc_version: "1.100.1",
            profile: crate::node_profile::NodeProfile::Dev,
            host_side: false,
        };
        for (name, version, flags) in [
            (
                "librocksdb-sys",
                "0.8.3+7.4.4",
                r#"["lz4","static","default"]"#,
            ),
            ("knf-rs-sys", "0.3.2", r#"["default"]"#),
            ("libnghttp2", "1.68.0", "[]"),
        ] {
            check_native_conflict(unit, name, version, flags);
            assert!(!capture_excluded(
                LibraryBuild {
                    host_side: true,
                    ..unit
                },
                name,
                version,
                flags
            ));
            assert!(!capture_excluded(unit, name, "0.1.0", flags));
        }
    }

    #[test]
    fn apple_native_capture_scope() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile::Dev;
        for (target, host_side, profile, name, version, flags) in [
            (
                "aarch64-apple-darwin",
                false,
                Dev,
                "pg_query",
                "18.1.0",
                "[]",
            ),
            (
                "aarch64-apple-darwin",
                false,
                Dev,
                "knf-rs-sys",
                "0.3.2",
                r#"["default"]"#,
            ),
            (
                "aarch64-apple-ios",
                false,
                Dev,
                "aws-lc-sys",
                "0.41.0",
                r#"["ssl","default","bindgen","all-bindings"]"#,
            ),
            (
                "aarch64-apple-darwin",
                false,
                Dev,
                "time-tz",
                "2.0.0",
                r#"["default","db"]"#,
            ),
            (
                "aarch64-apple-darwin",
                false,
                Dev,
                "utoipa-swagger-ui",
                "9.0.2",
                r#"["vendored","url","default","axum"]"#,
            ),
        ] {
            check_native_conflict(
                LibraryBuild {
                    target,
                    host_side,
                    profile,
                    rustc_version: "1.100.1",
                },
                name,
                version,
                flags,
            );
        }
    }

    #[test]
    fn windows_native_capture_scope() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile::Dev;
        let windows = LibraryBuild::WIN_X64;
        for (target, host_side, profile, name, version, flags) in [
            (
                windows,
                true,
                Dev,
                "aws-lc-sys",
                "0.40.0",
                r#"["default","all-bindings","prebuilt-nasm"]"#,
            ),
            (
                windows,
                true,
                Dev,
                "aws-lc-sys",
                "0.47.0",
                r#"["prebuilt-nasm"]"#,
            ),
            (
                windows,
                true,
                Dev,
                "aws-lc-sys",
                "0.47.0",
                r#"["unstable","prebuilt-nasm"]"#,
            ),
            (
                windows,
                false,
                Dev,
                "liblzma-sys",
                "0.4.9",
                r#"["bindgen"]"#,
            ),
            (
                windows,
                false,
                Dev,
                "liblzma-sys",
                "0.4.9",
                r#"["bindgen","static"]"#,
            ),
            (
                windows,
                false,
                Dev,
                "lmdb-master-sys",
                "0.2.6",
                r#"["default"]"#,
            ),
            (
                windows,
                false,
                Dev,
                "zstd-sys",
                "2.2.0+zstd.1.6.0",
                r#"["legacy","std","zdict_builder"]"#,
            ),
            (
                windows,
                false,
                Dev,
                "libsqlite3-sys",
                "0.30.1",
                r#"["bundled","bundled_bindings","cc","default","min_sqlite_version_3_14_0","pkg-config","vcpkg"]"#,
            ),
        ] {
            check_native_conflict(
                LibraryBuild {
                    target,
                    host_side,
                    profile,
                    rustc_version: "1.100.1",
                },
                name,
                version,
                flags,
            );
        }
    }

    #[test]
    fn native_conflicts_are_scoped_to_the_observed_builds() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile::{Dev, Release};
        let mac = "aarch64-apple-darwin";
        let linux = "x86_64-unknown-linux-gnu";
        let android = "aarch64-linux-android";
        let wasm = "wasm32-unknown-unknown";
        for (target, host_side, profile, name, version, flags) in [
            (
                mac,
                false,
                Dev,
                "webrender",
                "0.70.1",
                r#"["default","serde","static_freetype"]"#,
            ),
            (mac, false, Dev, "libgit2-sys", "0.12.26+1.3.0", "[]"),
            (
                mac,
                false,
                Dev,
                "tikv-jemalloc-sys",
                "0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7",
                r#"["background_threads_runtime_support","default","profiling"]"#,
            ),
            (
                mac,
                false,
                Dev,
                "tikv-jemalloc-sys",
                "0.5.4+5.3.0-patched",
                r#"["background_threads_runtime_support"]"#,
            ),
            (
                wasm,
                false,
                Release,
                "libz-sys",
                "1.1.33",
                r#"["default","libc","stock-zlib"]"#,
            ),
        ] {
            check_native_conflict(
                LibraryBuild {
                    target,
                    host_side,
                    profile,
                    rustc_version: "1.100.1",
                },
                name,
                version,
                flags,
            );
        }
        for target in [
            linux,
            android,
            wasm,
            mac,
            "aarch64-apple-ios",
            "aarch64-apple-ios-sim",
        ] {
            for host_side in [true, false] {
                let build = LibraryBuild {
                    target,
                    host_side,
                    profile: Release,
                    rustc_version: "1.100.1",
                };
                assert_eq!(
                    capture_excluded(build, "libz-ng-sys", "1.1.33", "[]"),
                    !host_side
                        && [
                            linux,
                            android,
                            mac,
                            "aarch64-apple-ios",
                            "aarch64-apple-ios-sim"
                        ]
                        .contains(&target)
                );
                assert_eq!(
                    capture_excluded(build, "libz-sys", "1.1.33", r#"["libc","cmake","zlib-ng"]"#),
                    target == linux || (!host_side && [android, wasm].contains(&target))
                );
                assert_eq!(
                    capture_excluded(
                        LibraryBuild {
                            profile: Dev,
                            ..build
                        },
                        "rquickjs-sys",
                        "0.14.0",
                        r#"["bindgen","bindgen-rs"]"#
                    ),
                    target == mac || (!host_side && target.starts_with("aarch64-apple-ios"))
                );
            }
        }
    }

    #[test]
    fn windows_release_native_capture_scope() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile::Release;
        let arm = LibraryBuild::WIN_ARM64;
        for (target, host_side, name, version, flags) in [
            (
                arm,
                false,
                "ring",
                "0.17.14",
                r#"["alloc","default","dev_urandom_fallback","std"]"#,
            ),
            (
                arm,
                false,
                "ring",
                "0.17.14",
                r#"["alloc","default","dev_urandom_fallback"]"#,
            ),
            (
                arm,
                false,
                "libsqlite3-sys",
                "0.30.1",
                r#"["bundled","bundled_bindings","cc","default","min_sqlite_version_3_14_0","pkg-config","vcpkg"]"#,
            ),
            (arm, false, "liblzma-sys", "0.4.9", r#"["bindgen"]"#),
            (
                arm,
                false,
                "ring",
                "0.17.14",
                r#"["alloc","default","dev_urandom_fallback","std","wasm32_unknown_unknown_js"]"#,
            ),
            (
                arm,
                false,
                "zstd-sys",
                "2.2.0+zstd.1.6.0",
                r#"["legacy","std","zdict_builder","zstdmt"]"#,
            ),
            (arm, false, "psm", "0.1.32", "[]"),
            (
                arm,
                false,
                "zstd-sys",
                "2.2.0+zstd.1.6.0",
                r#"["default","legacy","std","zdict_builder"]"#,
            ),
            (LibraryBuild::WIN_X64, true, "psm", "0.1.32", "[]"),
        ] {
            let unit = LibraryBuild {
                target,
                host_side,
                profile: Release,
                rustc_version: "1.100.1",
            };
            assert!(capture_excluded(unit, name, version, flags));
            assert!(!capture_excluded(unit, name, version, r#"["default"]"#));
            assert_eq!(
                capture_excluded(
                    LibraryBuild {
                        host_side: !host_side,
                        ..unit
                    },
                    name,
                    version,
                    flags
                ),
                target == LibraryBuild::WIN_X64 && name == "psm"
            );
            assert!(!capture_excluded(
                LibraryBuild {
                    rustc_version: "1.101.0",
                    ..unit
                },
                name,
                version,
                flags
            ));
        }
    }

    fn check_other_compilers(
        build: super::LibraryBuild<'_>,
        name: &str,
        version: &str,
        features: &str,
        adjacent: &str,
    ) {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile;
        let excluded = |unit, flags| capture_excluded(unit, name, version, flags);
        for other in [
            LibraryBuild {
                rustc_version: "1.101.0",
                ..build
            },
            LibraryBuild {
                rustc_version: "1.99.1",
                ..build
            },
            LibraryBuild {
                rustc_version: "1.101.0",
                profile: NodeProfile::Release,
                ..build
            },
        ] {
            let mac_libgit2 = other.rustc_version == "1.99.1"
                && other.target == "aarch64-apple-darwin"
                && !other.host_side
                && name == "libgit2-sys"
                && version == "0.18.8+1.9.7"
                && features == "[]";
            assert_eq!(
                excluded(other, features),
                mac_libgit2,
                "{name} {features} {}",
                other.target
            );
            assert!(!excluded(other, adjacent));
        }
    }

    fn check_release_scope(
        build: super::LibraryBuild<'_>,
        name: &str,
        version: &str,
        features: &str,
        adjacent: &str,
    ) {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile;
        let excluded =
            |unit: LibraryBuild<'_>, flags: &str| capture_excluded(unit, name, version, flags);
        let release = LibraryBuild {
            profile: NodeProfile::Release,
            ..build
        };
        let bundled = matches!(
            (name, features),
            (
                "libsqlite3-sys",
                r#"["bundled","bundled_bindings","cc","pkg-config","vcpkg"]"#
            ) | ("libz-sys", r#"["stock-zlib","default","libc"]"#)
        );
        let both_profiles = (bundled
            && matches!(
                build.target,
                LibraryBuild::WIN_X64 | LibraryBuild::WIN_ARM64
            )
            && !build.host_side)
            || matches!(
                (build.target, name, features),
                ("x86_64-unknown-linux-gnu", "libz-ng-sys", "[]")
                    | (
                        "aarch64-linux-android",
                        "libz-sys",
                        r#"["cmake","libc","zlib-ng"]"#
                    )
            )
            || build.target == "x86_64-pc-windows-msvc"
                && !build.host_side
                && matches!(
                    (name, features),
                    ("arborium-json" | "arborium-tree-sitter" | "lzma-sys", _)
                        | ("bzip2-sys" | "lz4-sys" | "psm", "[]")
                        | ("libz-sys", r#"["libc"]"#)
                        | (
                            "zstd-sys",
                            r#"["default","legacy","std","zdict_builder"]"#
                                | r#"["legacy","std","zdict_builder","zstdmt"]"#
                        )
                        | (
                            "ring",
                            r#"["default","alloc","dev_urandom_fallback"]"#
                                | r#"["alloc","default","dev_urandom_fallback","std"]"#
                                | r#"["alloc","default","dev_urandom_fallback","std","wasm32_unknown_unknown_js"]"#
                        )
                );
        let host_conflict = build.target == LibraryBuild::WIN_X64
            && matches!(
                (name, features),
                ("psm", "[]") | ("aws-lc-sys", r#"["prebuilt-nasm"]"#)
            );
        assert_eq!(
            excluded(release, features),
            both_profiles || (host_conflict && build.host_side),
            "{name} {features}"
        );
        assert!(!excluded(release, adjacent));
        let arm = LibraryBuild {
            target: LibraryBuild::WIN_ARM64,
            ..release
        };
        assert_eq!(
            excluded(arm, features),
            !arm.host_side
                && (bundled
                    || matches!(
                        (name, features),
                        ("pq-sys", r#"["pkg-config","default"]"#)
                            | ("psm" | "onig_sys", "[]")
                            | (
                                "ring",
                                r#"["default","alloc","dev_urandom_fallback"]"#
                                    | r#"["alloc","default","dev_urandom_fallback","std"]"#
                                    | r#"["alloc","default","dev_urandom_fallback","std","wasm32_unknown_unknown_js"]"#
                            )
                            | (
                                "zstd-sys",
                                r#"["default","legacy","std","zdict_builder"]"#
                                    | r#"["legacy","std","zdict_builder","zstdmt"]"#
                            )
                            | ("liblzma-sys", r#"["bindgen"]"#)
                    ))
        );
        assert_eq!(
            excluded(
                LibraryBuild {
                    host_side: true,
                    ..release
                },
                features
            ),
            host_conflict
        );
    }

    fn comparison_target(name: &str, features: &str, host_side: bool) -> &'static str {
        if matches!(name, "aws-lc-sys" | "pq-sys" | "liblzma-sys")
            || (host_side && name == "libz-sys")
        {
            "aarch64-unknown-linux-gnu"
        } else if name == "libz-sys" && features == r#"["static","libc"]"# {
            "aarch64-linux-android"
        } else if matches!(
            name,
            "libdbus-sys" | "libssh2-sys" | "libz-ng-sys" | "pg_query"
        ) || (host_side && name == "libgit2-sys")
        {
            "x86_64-pc-windows-msvc"
        } else if matches!(name, "libnghttp2-sys" | "librocksdb-sys" | "whisper-rs-sys") {
            "aarch64-unknown-linux-gnu"
        } else {
            "x86_64-unknown-linux-gnu"
        }
    }

    fn check_capture_scope(
        target: &str,
        host_side: bool,
        name: &str,
        version: &str,
        features: &str,
        adjacent: &str,
    ) {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile;
        let build = LibraryBuild {
            rustc_version: "1.100.1",
            target,
            profile: NodeProfile::Dev,
            host_side,
        };
        let excluded = |unit: LibraryBuild<'_>, version: &str, flags: &str| {
            capture_excluded(unit, name, version, flags)
        };
        assert!(excluded(build, version, features));
        assert_eq!(
            excluded(build, version, adjacent),
            target == LibraryBuild::WIN_X64 && !host_side && name == "lzma-sys" && adjacent == "[]"
        );
        if matches!(name, "libz-ng-sys" | "libz-sys") {
            assert!(!excluded(build, "1.1.32", features));
        }
        if let Some((without_metadata, _)) = version.split_once('+') {
            assert!(!excluded(build, without_metadata, features));
        }
        assert!(!excluded(build, &format!("{version}-rc.1"), features));
        let opposite = LibraryBuild {
            host_side: !build.host_side,
            ..build
        };
        assert_eq!(
            excluded(opposite, version, features),
            matches!(
                (target, name, version, features),
                ("aarch64-apple-darwin", "libgit2-sys", "0.18.8+1.9.7", "[]")
                    | (
                        "aarch64-apple-darwin",
                        "aws-lc-sys",
                        "0.40.0",
                        r#"["prebuilt-nasm","default","all-bindings"]"#
                    )
                    | ("x86_64-pc-windows-msvc", "psm", "0.1.32", "[]")
                    | (
                        "x86_64-pc-windows-msvc",
                        "blake3",
                        "1.8.9",
                        r#"["std","default"]"#
                    )
                    | (
                        "x86_64-pc-windows-msvc",
                        "libz-sys",
                        "1.1.33",
                        r#"["libc"]"#
                    )
                    | (
                        "x86_64-pc-windows-msvc",
                        "aws-lc-sys",
                        "0.47.0",
                        r#"["prebuilt-nasm"]"#
                    )
                    | ("x86_64-pc-windows-msvc", "bzip2-sys", "0.1.13+1.0.8", "[]")
                    | (
                        "x86_64-pc-windows-msvc",
                        "zstd-sys",
                        "2.2.0+zstd.1.6.0",
                        r#"["std"]"#
                    )
                    | (
                        "x86_64-pc-windows-msvc",
                        "ring",
                        "0.17.14",
                        r#"["default","alloc","dev_urandom_fallback"]"#
                    )
            )
        );
        let other_target = comparison_target(name, features, host_side);
        check_other_compilers(build, name, version, features, adjacent);
        check_release_scope(build, name, version, features, adjacent);
        {
            let other = LibraryBuild {
                target: other_target,
                ..build
            };
            assert_eq!(
                excluded(other, version, features),
                other_target == "x86_64-unknown-linux-gnu"
                    && name == "libz-sys"
                    && features == r#"["cmake","libc","zlib-ng"]"#
            );
        }
    }

    #[test]
    fn missing_build_requirements_are_specific_to_the_target_and_features() {
        let mac = "aarch64-apple-darwin";
        let ios = "aarch64-apple-ios";
        for target in [mac, ios] {
            check_capture_scope(
                target,
                false,
                "userfaultfd-sys",
                "0.6.0",
                r#"["default"]"#,
                "[]",
            );
        }
        for target in [ios, "aarch64-apple-ios-sim"] {
            check_capture_scope(
                target,
                false,
                "libspa-sys",
                "0.10.1",
                "[]",
                r#"["v0_3_65"]"#,
            );
        }
        for (name, flags) in [
            ("lindera-unidic", r#"["embed-unidic"]"#),
            ("lindera-ko-dic", r#"["embed-ko-dic"]"#),
        ] {
            check_capture_scope(mac, false, name, "5.3.0", flags, "[]");
        }
        check_capture_scope(
            super::LibraryBuild::WIN_X64,
            false,
            "libdeflate-sys",
            "1.27.0",
            "[]",
            r#"["dynamic"]"#,
        );
    }

    #[test]
    fn linux_x64_ssh2_requires_the_observed_dev_configuration() {
        check_capture_scope(
            "x86_64-unknown-linux-gnu",
            false,
            "libssh2-sys",
            "0.3.4",
            "[]",
            r#"["vendored-openssl"]"#,
        );
    }

    #[test]
    fn local_macro_consumers_are_scoped_to_the_signed_coordinates() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile;
        for (rustc_version, target, name, version, features) in [
            (
                "1.99.1",
                "x86_64-pc-windows-msvc",
                "wiggle",
                "36.0.20",
                "[]",
            ),
            ("1.100.1", "aarch64-apple-darwin", "wiggle", "36.0.23", "[]"),
            (
                "1.100.1",
                "aarch64-apple-darwin",
                "wasmtime",
                "46.0.3",
                r#"["runtime","component-model"]"#,
            ),
        ] {
            let build = LibraryBuild {
                rustc_version,
                target,
                profile: NodeProfile::Dev,
                host_side: false,
            };
            assert!(capture_excluded(build, name, version, features));
            assert!(!capture_excluded(build, name, version, r#"["default"]"#));
            for other in [
                LibraryBuild {
                    host_side: true,
                    ..build
                },
                LibraryBuild {
                    profile: NodeProfile::Release,
                    ..build
                },
                LibraryBuild {
                    rustc_version: "1.101.0",
                    ..build
                },
                LibraryBuild {
                    target: "x86_64-unknown-linux-gnu",
                    ..build
                },
            ] {
                assert!(!capture_excluded(other, name, version, features));
            }
        }
    }

    #[test]
    fn linux_libgit2_capture_conflict_is_specific_to_the_older_compiler() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile;
        let build = LibraryBuild {
            target: "aarch64-unknown-linux-gnu",
            rustc_version: "1.99.1",
            profile: NodeProfile::Dev,
            host_side: false,
        };
        let excluded = |unit, flags| capture_excluded(unit, "libgit2-sys", "0.18.8+1.9.7", flags);
        assert!(excluded(build, "[]"));
        assert!(!excluded(build, r#"["https","openssl-sys"]"#));
        for other in [
            LibraryBuild {
                rustc_version: "1.100.1",
                ..build
            },
            LibraryBuild {
                rustc_version: "1.101.0",
                ..build
            },
            LibraryBuild {
                target: "x86_64-unknown-linux-gnu",
                ..build
            },
            LibraryBuild {
                profile: NodeProfile::Release,
                ..build
            },
            LibraryBuild {
                host_side: true,
                ..build
            },
        ] {
            assert!(!excluded(other, "[]"));
        }
    }

    #[test]
    fn native_capture_conflicts_keep_adjacent_dev_units_eligible() {
        check_capture_scope(
            "aarch64-apple-darwin",
            true,
            "libgit2-sys",
            "0.14.2+1.5.1",
            "[]",
            r#"["https","openssl-sys"]"#,
        );
        for target in ["aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"] {
            check_capture_scope(
                target,
                false,
                "libdbus-sys",
                "0.2.7",
                r#"["vendored","pkg-config","default","cc"]"#,
                r#"["default","pkg-config"]"#,
            );
        }
        check_capture_scope(
            "aarch64-apple-darwin",
            false,
            "aws-lc-sys",
            "0.40.0",
            r#"["prebuilt-nasm","default","all-bindings"]"#,
            r#"["all-bindings","default"]"#,
        );
        for target in ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"] {
            check_capture_scope(
                target,
                false,
                "aws-lc-sys",
                "0.41.0",
                r#"["ssl","default","bindgen","all-bindings"]"#,
                r#"["all-bindings","bindgen","default"]"#,
            );
        }
        check_capture_scope(
            "x86_64-unknown-linux-gnu",
            false,
            "pg_query",
            "18.1.0",
            "[]",
            r#"["default"]"#,
        );
        check_capture_scope(
            "aarch64-unknown-linux-gnu",
            false,
            "knf-rs-sys",
            "0.3.2",
            r#"["default"]"#,
            "[]",
        );
        check_capture_scope(
            "x86_64-pc-windows-msvc",
            false,
            "wasmtime-internal-fiber",
            "48.0.10",
            r#"["std"]"#,
            "[]",
        );
    }

    #[test]
    fn conflicting_static_libraries_and_generated_paths_are_target_specific() {
        let windows = "x86_64-pc-windows-msvc";
        let arm = "aarch64-unknown-linux-gnu";
        check_capture_scope(arm, false, "pg_query", "18.1.0", "[]", r#"["default"]"#);
        for target in [windows, arm, "x86_64-unknown-linux-gnu"] {
            check_capture_scope(
                target,
                false,
                "libz-sys",
                "1.1.33",
                r#"["static","libc"]"#,
                r#"["static"]"#,
            );
        }
        for (target, name, version, flags, adjacent) in [
            (
                windows,
                "cranelift-assembler-x64",
                "0.135.10",
                r"[]",
                r#"["fuzz"]"#,
            ),
            (
                windows,
                "esaxx-rs",
                "0.1.10",
                r#"["cc","cpp"]"#,
                r#"["cc"]"#,
            ),
            (windows, "link-cplusplus", "1.0.12", r#"["default"]"#, r"[]"),
            (windows, "onig_sys", "69.9.3", r"[]", r#"["generate"]"#),
            (
                windows,
                "ring",
                "0.17.14",
                r#"["alloc","default","dev_urandom_fallback","std","wasm32_unknown_unknown_js"]"#,
                r#"["alloc","default","std","wasm32_unknown_unknown_js"]"#,
            ),
            (
                windows,
                "zstd-sys",
                "2.2.0+zstd.1.6.0",
                r#"["default","legacy","std","zdict_builder"]"#,
                r#"["legacy","std"]"#,
            ),
            (
                windows,
                "zstd-sys",
                "2.2.0+zstd.1.6.0",
                r#"["experimental","legacy","std","zdict_builder"]"#,
                r#"["legacy","std"]"#,
            ),
            (
                windows,
                "bzip2-sys",
                "0.1.13+1.0.8",
                r#"["static"]"#,
                r#"["__disabled"]"#,
            ),
            (
                windows,
                "lz4-sys",
                "1.11.1+lz4-1.10.0",
                "[]",
                r#"["default"]"#,
            ),
            (
                windows,
                "blake3",
                "1.8.9",
                r#"["default","digest","std","traits-preview"]"#,
                r#"["default","digest","std"]"#,
            ),
            (
                "x86_64-unknown-linux-gnu",
                "librocksdb-sys",
                "0.11.0+8.1.1",
                r#"["static","lz4-sys","lz4","default"]"#,
                r#"["default","static"]"#,
            ),
            (
                "x86_64-unknown-linux-gnu",
                "whisper-rs-sys",
                "0.11.1",
                "[]",
                r#"["cuda"]"#,
            ),
            (
                arm,
                "cranelift-assembler-x64",
                "0.135.10",
                "[]",
                r#"["default"]"#,
            ),
        ] {
            check_capture_scope(target, false, name, version, flags, adjacent);
        }
    }

    #[test]
    fn windows_generated_archive_conflicts_require_the_captured_side_and_features() {
        let windows = "x86_64-pc-windows-msvc";
        let bundled = r#"["bundled","bundled_bindings","cc","pkg-config","vcpkg"]"#;
        let notify = r#"["bundled","bundled_bindings","cc","pkg-config","unlock_notify","vcpkg"]"#;
        for (host, name, version, features, adjacent) in [
            (
                false,
                "libz-sys",
                "1.1.33",
                r#"["stock-zlib","default","libc"]"#,
                r#"["default","libc"]"#,
            ),
            (false, "aws-lc-sys", "0.47.0", r#"["prebuilt-nasm"]"#, "[]"),
            (true, "bzip2-sys", "0.1.13+1.0.8", "[]", r#"["static"]"#),
            (
                true,
                "zstd-sys",
                "2.2.0+zstd.1.6.0",
                r#"["std"]"#,
                r#"["std","zstdmt"]"#,
            ),
            (true, "libsqlite3-sys", "0.37.0", bundled, notify),
            (false, "libsqlite3-sys", "0.30.1", notify, bundled),
            (
                false,
                "libsqlite3-sys",
                "0.37.0",
                r#"["bundled","bundled_bindings","cc","default","min_sqlite_version_3_34_1","pkg-config","unlock_notify","vcpkg"]"#,
                notify,
            ),
            (
                false,
                "ring",
                "0.17.14",
                r#"["alloc","default","dev_urandom_fallback","std"]"#,
                r#"["alloc","std"]"#,
            ),
            (true, "libsqlite3-sys", "0.40.0", bundled, notify),
            (false, "libsqlite3-sys", "0.40.0", notify, bundled),
        ] {
            check_capture_scope(windows, host, name, version, features, adjacent);
        }
    }

    #[test]
    fn conflicting_host_archives_are_scoped_to_the_captured_inputs() {
        for linux in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
            check_capture_scope(
                linux,
                true,
                "libgit2-sys",
                "0.18.8+1.9.7",
                r#"["openssl-sys","https"]"#,
                "[]",
            );
        }
        check_capture_scope(
            "x86_64-pc-windows-msvc",
            true,
            "ring",
            "0.17.14",
            r#"["default","alloc","dev_urandom_fallback"]"#,
            r#"["alloc","default","dev_urandom_fallback","std"]"#,
        );
    }

    #[test]
    fn check_and_link_conflicts_keep_other_feature_sets_eligible() {
        let windows = "x86_64-pc-windows-msvc";
        for (target, name, version, features, adjacent) in [
            (
                windows,
                "blake3",
                "1.8.9",
                r#"["std","default"]"#,
                r#"["default","pure","std"]"#,
            ),
            (
                windows,
                "libnghttp2-sys",
                "0.1.13+1.68.1",
                "[]",
                r#"["static"]"#,
            ),
            (
                windows,
                "libsqlite3-sys",
                "0.38.2",
                r#"["bundled","bundled_bindings","cc","default","min_sqlite_version_3_34_1","pkg-config","vcpkg"]"#,
                r#"["default","min_sqlite_version_3_34_1","pkg-config","vcpkg"]"#,
            ),
            (
                "aarch64-apple-darwin",
                "libgit2-sys",
                "0.18.8+1.9.7",
                "[]",
                r#"["https","openssl-sys"]"#,
            ),
        ] {
            check_capture_scope(target, false, name, version, features, adjacent);
        }
    }

    #[test]
    fn failed_captures_require_the_observed_dev_configuration() {
        let windows = "x86_64-pc-windows-msvc";
        for (target, name, version, features, adjacent) in [
            (
                "aarch64-unknown-linux-gnu",
                "libz-ng-sys",
                "1.1.33",
                "[]",
                r#"["static"]"#,
            ),
            (
                "x86_64-unknown-linux-gnu",
                "libnghttp2-sys",
                "0.1.13+1.68.1",
                "[]",
                r#"["static"]"#,
            ),
            (
                "x86_64-unknown-linux-gnu",
                "libz-ng-sys",
                "1.1.33",
                "[]",
                r#"["static"]"#,
            ),
            (
                "aarch64-linux-android",
                "libz-sys",
                "1.1.33",
                r#"["cmake","libc","zlib-ng"]"#,
                r#"["libc"]"#,
            ),
            (
                windows,
                "bzip2-sys",
                "0.1.13+1.0.8",
                "[]",
                r#"["__disabled"]"#,
            ),
            (
                windows,
                "zstd-sys",
                "2.2.0+zstd.1.6.0",
                r#"["std"]"#,
                r#"["std","zstdmt"]"#,
            ),
            (windows, "lzma-sys", "0.1.20", r#"["static"]"#, "[]"),
            (
                "aarch64-apple-darwin",
                "libgit2-sys",
                "0.15.2+1.6.4",
                "[]",
                r#"["https"]"#,
            ),
            (
                "aarch64-apple-darwin",
                "pq-sys",
                "0.7.10",
                r#"["pkg-config","default"]"#,
                "[]",
            ),
            (
                "wasm32-unknown-unknown",
                "libsqlite3-sys",
                "0.39.1",
                r#"["bundled","bundled_bindings","cc","pkg-config","vcpkg"]"#,
                r#"["bundled","bundled_bindings","cc"]"#,
            ),
            (windows, "arborium-json", "2.18.2", "[]", r#"["default"]"#),
            (
                windows,
                "arborium-tree-sitter",
                "2.18.2",
                r#"["std","default"]"#,
                "[]",
            ),
            (
                windows,
                "ring",
                "0.17.14",
                r#"["default","alloc","dev_urandom_fallback"]"#,
                r#"["alloc","dev_urandom_fallback"]"#,
            ),
            (
                windows,
                "zstd-sys",
                "2.2.0+zstd.1.6.0",
                r#"["legacy","std","zdict_builder","zstdmt"]"#,
                r#"["legacy","std"]"#,
            ),
        ] {
            check_capture_scope(target, false, name, version, features, adjacent);
        }
    }

    #[test]
    fn windows_arm64_pq_release_scope() {
        use super::LibraryBuild;
        let unit = LibraryBuild {
            target: LibraryBuild::WIN_ARM64,
            profile: crate::node_profile::NodeProfile::Release,
            rustc_version: "1.100.1",
            host_side: false,
        };
        let flags = r#"["pkg-config","default"]"#;
        check_native_conflict(unit, "pq-sys", "0.7.10", flags);
        assert!(!capture_excluded(unit, "pq-sys", "0.7.9", flags));
        assert!(!capture_excluded(
            unit,
            "pq-sys",
            "0.7.10",
            r#"["pkg-config"]"#
        ));
        for other in [
            LibraryBuild {
                host_side: true,
                ..unit
            },
            LibraryBuild {
                target: LibraryBuild::WIN_X64,
                ..unit
            },
        ] {
            assert!(!capture_excluded(other, "pq-sys", "0.7.10", flags));
        }
    }

    #[test]
    fn std_only_zstd_is_still_eligible_on_windows_arm64() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile;
        assert!(
            LibraryBuild {
                target: "aarch64-pc-windows-msvc",
                rustc_version: "1.100.1",
                profile: NodeProfile::Dev,
                host_side: false,
            }
            .stored_exclusion("zstd-sys", "2.2.0+zstd.1.6.0", r#"["std"]"#)
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn linux_dev_native_inputs_match_the_observed_roles() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile::{Dev, Release};
        for (host_side, name, version, flags, adjacent) in [
            (
                true,
                "libz-sys",
                "1.1.33",
                r#"["zlib-ng","libc","cmake"]"#,
                r#"["libc"]"#,
            ),
            (
                false,
                "liblzma-sys",
                "0.4.9",
                r#"["bindgen"]"#,
                r#"["bindgen","static"]"#,
            ),
            (
                false,
                "pq-sys",
                "0.7.10",
                r#"["pkg-config","default"]"#,
                r#"["default"]"#,
            ),
        ] {
            let unit = LibraryBuild {
                target: "x86_64-unknown-linux-gnu",
                rustc_version: "1.100.1",
                profile: Dev,
                host_side,
            };
            let excluded = |u, f| capture_excluded(u, name, version, f);
            assert!(excluded(unit, flags));
            assert!(!excluded(unit, adjacent));
            for other in [
                LibraryBuild {
                    host_side: !host_side,
                    ..unit
                },
                LibraryBuild {
                    target: "aarch64-unknown-linux-gnu",
                    ..unit
                },
                LibraryBuild {
                    rustc_version: "1.101.0",
                    ..unit
                },
            ] {
                assert_eq!(
                    excluded(other, flags),
                    name == "libz-sys" && other.host_side != host_side,
                    "{name}"
                );
            }
            assert_eq!(
                excluded(
                    LibraryBuild {
                        profile: Release,
                        ..unit
                    },
                    flags
                ),
                name == "libz-sys"
            );
        }
    }

    #[test]
    fn linux_pkg_config_conflicts_cover_both_sides_of_libnghttp2() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile;
        let name = "libnghttp2";
        let version = "1.68.0";
        for host_side in [false, true] {
            for target in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
                let build = LibraryBuild {
                    rustc_version: "1.100.1",
                    target,
                    profile: NodeProfile::Dev,
                    host_side,
                };
                let excluded = |unit: LibraryBuild<'_>, version: &str, flags: &str| {
                    capture_excluded(unit, name, version, flags)
                };
                assert!(excluded(build, version, "[]"));
                assert!(!excluded(build, version, r#"["static"]"#));
                assert!(!excluded(build, "1.68.1", "[]"));
                for other in [
                    LibraryBuild {
                        rustc_version: "1.101.0",
                        ..build
                    },
                    LibraryBuild {
                        profile: NodeProfile::Release,
                        ..build
                    },
                ] {
                    assert!(!excluded(other, version, "[]"));
                }
                let mac = LibraryBuild {
                    target: "aarch64-apple-darwin",
                    ..build
                };
                if host_side {
                    check_native_conflict(mac, name, version, "[]");
                } else {
                    assert!(!excluded(mac, version, "[]"));
                }
            }
        }
    }

    #[test]
    fn native_archives_require_the_observed_dev_configuration() {
        let windows = "x86_64-pc-windows-msvc";
        for (target, name, version, features, adjacent) in [
            (
                windows,
                "blake3",
                "1.8.9",
                r#"["rayon","std","default"]"#,
                r#"["default","pure","rayon","std"]"#,
            ),
            (
                windows,
                "blake3",
                "1.8.9",
                r#"["rayon","std","default","mmap"]"#,
                r#"["default","mmap","pure","rayon","std"]"#,
            ),
            (
                windows,
                "secp256k1-sys",
                "0.10.1",
                r#"["std","alloc","recovery"]"#,
                r#"["alloc","std"]"#,
            ),
            (windows, "psm", "0.1.32", "[]", r#"["default"]"#),
            (windows, "tree-sitter", "0.20.9", "[]", r#"["lazy_static"]"#),
            (
                windows,
                "tree-sitter",
                "0.27.2",
                r#"["default","std"]"#,
                r#"["std"]"#,
            ),
            (windows, "libz-sys", "1.1.33", r#"["libc"]"#, "[]"),
            (
                "aarch64-pc-windows-msvc",
                "libz-sys",
                "1.1.33",
                r#"["libc"]"#,
                "[]",
            ),
            (
                windows,
                "libsqlite3-sys",
                "0.39.1",
                r#"["bundled","bundled_bindings","cc","pkg-config","vcpkg"]"#,
                "[]",
            ),
            (
                "aarch64-pc-windows-msvc",
                "libsqlite3-sys",
                "0.39.1",
                r#"["bundled","bundled_bindings","cc","pkg-config","vcpkg"]"#,
                "[]",
            ),
            (
                "aarch64-apple-darwin",
                "rdkafka-sys",
                "4.11.1+2.16.0",
                r#"["libz","libz-sys"]"#,
                r#"["dynamic-linking"]"#,
            ),
        ] {
            check_capture_scope(target, false, name, version, features, adjacent);
        }
    }

    #[test]
    fn apple_toolchain_exclusions_are_exact_and_target_only() {
        use super::LibraryBuild;
        use crate::node_profile::NodeProfile;
        let mac = "aarch64-apple-darwin";
        let ios = "aarch64-apple-ios";
        let sim = "aarch64-apple-ios-sim";
        for (package, version, features, adjacent) in [
            (
                "audiopus_sys",
                "0.2.2",
                r#"["default"]"#,
                r#"["default","static"]"#,
            ),
            (
                "apple-cf",
                "0.9.3",
                r#"["iosurface","dispatch","default","cv","cm","cg"]"#,
                r#"["default"]"#,
            ),
        ] {
            for target in [mac, ios, sim, "aarch64-unknown-linux-gnu"] {
                let build = LibraryBuild {
                    rustc_version: "1.100.1",
                    target,
                    host_side: false,
                    profile: NodeProfile::Dev,
                };
                let excluded = |unit: LibraryBuild<'_>, v: &str, flags: &str| {
                    unit.stored_exclusion(package, v, flags).unwrap().is_some()
                };
                assert_eq!(
                    excluded(build, version, features),
                    target == mac
                        || (package == "audiopus_sys"
                            && matches!(target, "aarch64-apple-ios" | "aarch64-apple-ios-sim")),
                    "{package} {target}"
                );
                assert!(!excluded(build, version, adjacent));
                assert!(!excluded(build, &format!("{version}-rc.1"), features));
                assert!(!excluded(
                    LibraryBuild {
                        host_side: true,
                        ..build
                    },
                    version,
                    features
                ));
                assert!(!excluded(
                    LibraryBuild {
                        profile: NodeProfile::Release,
                        ..build
                    },
                    version,
                    features
                ));
                assert!(!excluded(
                    LibraryBuild {
                        rustc_version: "1.100.0",
                        ..build
                    },
                    version,
                    features
                ));
            }
        }
    }

    #[test]
    fn blake3_windows_archives_follow_target_features_and_exact_releases() {
        let x64 = "x86_64-pc-windows-msvc";
        let arm = "aarch64-pc-windows-msvc";
        let excluded = |version, target, features| {
            super::stored_library_cache_exclusion("blake3", version, features, target)
                .unwrap()
                .is_some()
        };
        for version in ["1.8.2", "1.8.7"] {
            for target in [x64, arm] {
                assert!(excluded(version, target, "[]"));
                assert!(!excluded(version, target, r#"["default","pure","std"]"#));
            }
            assert!(excluded(version, x64, r#"["no_neon"]"#));
            assert!(!excluded(version, arm, r#"["no_neon"]"#));
            assert!(!excluded(version, "x86_64-unknown-linux-gnu", "[]"));
            assert!(!excluded(version, "aarch64-apple-darwin", "[]"));
        }
        for version in [
            "1.8.1",
            "1.8.3",
            "1.8.6",
            "1.8.8",
            "1.8.7-rc.1",
            "1.8.7+custom",
        ] {
            assert!(!excluded(version, x64, "[]"));
        }
    }

    #[test]
    fn blake3_windows_archives_use_the_invocation_target_before_the_host() {
        let host = "x86_64-unknown-linux-gnu";
        let windows = "x86_64-pc-windows-msvc";
        let class = |target, host| {
            let mut parsed = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "blake3",
                "--crate-type",
                "rlib",
                "-C",
                "metadata=0102030405060708",
                "--out-dir",
                "target/debug/deps",
                "src/lib.rs",
            ]))
            .unwrap();
            parsed.target = target;
            parsed.unit_class(
                Ok(crate::public_cache::UnitSource::CratesIo {
                    package: "blake3".into(),
                    version: "1.8.7".into(),
                }),
                false,
                host,
            )
        };
        let refused = UnitClass::Uncached(UncachedReason::NonReproducibleNativeArchives);
        assert_eq!(class(None, windows), refused);
        assert_eq!(class(Some(windows.into()), host), refused);
        assert!(matches!(
            class(Some(host.into()), windows),
            UnitClass::Keyed { .. }
        ));
    }

    #[test]
    fn assembler_paths_are_confined_to_the_six_library_releases() {
        let target = "x86_64-unknown-linux-gnu";
        let package = "cranelift-assembler-x64";
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "cranelift_assembler_x64",
            "--crate-type",
            "rlib",
            "-C",
            "metadata=0102030405060708",
            "--out-dir",
            "target/debug/deps",
            "src/lib.rs",
        ]))
        .unwrap();
        for version in [
            "0.117.0", "0.117.1", "0.117.2", "0.118.0", "0.119.0", "0.119.1",
        ] {
            assert_eq!(
                super::stored_library_cache_exclusion(package, version, "[]", target).unwrap(),
                Some("embeds temporary build paths")
            );
            assert_eq!(
                parsed.unit_class(
                    Ok(crate::public_cache::UnitSource::CratesIo {
                        package: package.to_owned(),
                        version: version.to_owned()
                    }),
                    false,
                    target
                ),
                UnitClass::Uncached(UncachedReason::EmbeddedBuildPaths)
            );
            assert!(
                super::stored_library_cache_exclusion(
                    "cranelift-assembler-x64-meta",
                    version,
                    "[]",
                    target
                )
                .unwrap()
                .is_none()
            );
        }
        for version in [
            "0.116.0",
            "0.117.0-rc.1",
            "0.117.3",
            "0.118.1",
            "0.119.2",
            "0.120.0",
        ] {
            assert!(
                super::stored_library_cache_exclusion(package, version, "[]", target)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn compile_time_randomness_accounts_for_build_script_cfgs() {
        let linux = "x86_64-unknown-linux-gnu";
        let compile = r#"["compile-time-rng"]"#;
        let embedded = |version, flags, target| {
            super::stored_library_cache_exclusion("ahash", version, flags, target)
                .unwrap()
                .is_some()
        };
        assert!(embedded("0.5.10", compile, linux));
        assert!(!embedded("0.5.10", r#"["compile-time-rng","std"]"#, linux));
        assert!(!embedded("0.6.3", compile, linux));
        assert!(!embedded("0.7.9", compile, "aarch64-apple-darwin"));
        assert!(embedded("0.7.9", compile, "wasm32-unknown-unknown"));
        assert!(embedded("0.8.0", compile, linux));
    }

    #[test]
    fn compile_time_randomness_tracks_the_active_rng_branch() {
        let mut parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "ahash",
            "--crate-type",
            "rlib",
            "-C",
            "metadata=0102030405060708",
            "--out-dir",
            "target/debug/deps",
            "--cfg",
            r#"feature="compile-time-rng""#,
            "src/lib.rs",
        ]))
        .unwrap();
        let classify = |parsed: &ParsedRustcArgs, package: &str| {
            parsed.unit_class(
                Ok(crate::public_cache::UnitSource::CratesIo {
                    package: package.to_owned(),
                    version: "0.8.15".to_owned(),
                }),
                false,
                "x86_64-unknown-linux-gnu",
            )
        };
        let uncached = UnitClass::Uncached(UncachedReason::CompileTimeRandomness);
        assert_eq!(classify(&parsed, "ahash"), uncached);
        assert!(matches!(
            classify(&parsed, "other"),
            UnitClass::Keyed { .. }
        ));
        parsed.features.insert("runtime-rng".to_owned());
        assert!(matches!(
            classify(&parsed, "ahash"),
            UnitClass::Keyed { .. }
        ));
        parsed.cfgs.insert("fuzzing".to_owned());
        assert_eq!(classify(&parsed, "ahash"), uncached);
        for (v, expected) in [
            ("0.1.4", false),
            ("0.1.5", true),
            ("0.2.13", true),
            ("0.2.14", false),
        ] {
            assert_eq!(
                super::stored_library_cache_exclusion("ahash", v, "[]", "x86_64-unknown-linux-gnu")
                    .unwrap()
                    .is_some(),
                expected
            );
        }
    }

    #[test]
    fn parses_debug_rlib_invocation() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "--target",
            "aarch64-apple-darwin",
            "--cfg",
            "feature=\"default\"",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "extra-filename=-abc123",
            "-C",
            "opt-level=0",
            "-C",
            "debug-assertions=yes",
        ]))
        .expect("parser should succeed");

        assert_eq!(parsed.crate_name, "itoa");
        assert_eq!(parsed.target.as_deref(), Some("aarch64-apple-darwin"));
        assert_eq!(parsed.c_metadata.as_deref(), Some("abc123"));
        assert!(keyed(&parsed));
        assert!(parsed.features.contains("default"));
        assert!(
            parsed
                .output_rlib_path()
                .expect("rlib path")
                .ends_with("libitoa-abc123.rlib")
        );
    }

    #[test]
    fn parses_the_equals_spellings_of_every_flag_cargo_can_emit() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name=itoa",
            "--crate-type=rlib",
            "--target=aarch64-apple-darwin",
            "--cfg=feature=\"default\"",
            "--out-dir=/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "extra-filename=-abc123",
            "-C",
            "opt-level=0",
            "-C",
            "debug-assertions=yes",
        ]))
        .expect("parser should succeed");

        assert_eq!(parsed.crate_name, "itoa");
        assert_eq!(parsed.crate_types, vec!["rlib"]);
        assert_eq!(parsed.target.as_deref(), Some("aarch64-apple-darwin"));
        assert_eq!(parsed.c_metadata.as_deref(), Some("abc123"));
        assert_eq!(
            parsed.out_dir.as_deref(),
            Some(std::path::Path::new("/tmp/out"))
        );
        assert!(keyed(&parsed));
        assert!(parsed.features.contains("default"));
        assert!(
            parsed
                .output_rlib_path()
                .expect("rlib path")
                .ends_with("libitoa-abc123.rlib")
        );
    }

    #[test]
    fn equals_and_space_spellings_produce_the_same_parse() {
        let space = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "--crate-type",
            "cdylib",
            "--target",
            "aarch64-apple-darwin",
            "--cfg",
            "feature=\"serde\"",
            "--cfg",
            "unix",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "extra-filename=-abc123",
        ]))
        .expect("space spelling parses");
        let equals = ParsedRustcArgs::parse(&args(&[
            "--crate-name=itoa",
            "--crate-type=rlib",
            "--crate-type=cdylib",
            "--target=aarch64-apple-darwin",
            "--cfg=feature=\"serde\"",
            "--cfg=unix",
            "--out-dir=/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "extra-filename=-abc123",
        ]))
        .expect("equals spelling parses");

        assert_eq!(space.crate_name, equals.crate_name);
        assert_eq!(space.crate_types, equals.crate_types);
        assert_eq!(space.target, equals.target);
        assert_eq!(space.features, equals.features);
        assert_eq!(space.cfgs, equals.cfgs);
        assert_eq!(space.cfgs, BTreeSet::from(["unix".to_owned()]));
        assert_eq!(space.out_dir, equals.out_dir);
        assert_eq!(space.c_metadata, equals.c_metadata);
        assert_eq!(space.extra_filename, equals.extra_filename);
    }

    #[test]
    fn rejects_custom_codegen() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "target-cpu=native",
        ]))
        .expect("parser should succeed");

        assert!(!keyed(&parsed));
    }

    #[test]
    fn proc_macro_is_cacheable_without_debug_profile() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "serde_derive",
            "--crate-type",
            "proc-macro",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=pm123",
            "-C",
            "opt-level=3",
        ]))
        .expect("parser should succeed");

        assert!(keyed(&parsed));
        assert!(parsed.is_proc_macro());
    }

    #[test]
    fn release_profile_is_cacheable_because_the_profile_is_identity() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "opt-level=3",
            "-C",
            "debug-assertions=no",
        ]))
        .expect("parser should succeed");

        assert!(keyed(&parsed));
        let profile = parsed.profile().expect("profile");
        assert_eq!(profile.opt_level, "3");
        assert!(!profile.debug_assertions);
    }

    #[test]
    fn primary_package_is_never_locally_cacheable() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
        ]))
        .expect("parser should succeed");

        assert!(keyed(&parsed));
        let primary_class = parsed.unit_class(Ok(test_source()), true, "x86_64-unknown-linux-gnu");
        assert!(
            matches!(
                primary_class,
                UnitClass::Keyed {
                    local_only: true,
                    ..
                }
            ),
            "non-incremental primary library should be keyed local-only: {primary_class:?}"
        );
    }

    #[test]
    fn an_unresolved_native_target_cpu_is_never_cached() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "target-cpu=native",
        ]))
        .expect("parser should succeed");

        // `native` is still keyed: the wrapper resolves it to the
        // concrete CPU before classifying. A `native` that survives to
        // the classifier means resolution failed — never cached.
        assert_eq!(
            parsed.extra_codegen.first().map(String::as_str),
            Some("-C target-cpu=native")
        );
        assert_eq!(
            parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
            UnitClass::Uncached(UncachedReason::UnfoldableOption(
                "-C target-cpu=native".to_owned()
            ))
        );
    }

    #[test]
    fn link_only_codegen_options_stay_cacheable_for_an_rlib() {
        for option in [
            "link-arg=-fuse-ld=mold",
            "link-args=-fuse-ld=mold -Wl,--as-needed",
            "linker=clang",
            "linker-flavor=gcc",
            "link-self-contained=y",
        ] {
            let parsed = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "itoa",
                "--crate-type",
                "rlib",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--out-dir",
                "/tmp/out",
                "-C",
                "metadata=abc123",
                "-C",
                option,
            ]))
            .expect("parser should succeed");

            assert_eq!(
                parsed.extra_codegen,
                Vec::<String>::new(),
                "{option} marked custom"
            );
            assert!(keyed(&parsed), "{option} made unit uncacheable");
        }
    }

    #[test]
    fn direct_linker_operands_need_no_known_extension() {
        let mut parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name=demo",
            "--crate-type=cdylib",
            "--emit=link",
            "--out-dir=out",
            "-Clink-arg=object",
            "-Clink-arg=libfoo.so.2",
            "-Clink-arg=-Wl,more.o",
        ]))
        .unwrap();
        let inputs = parsed.link_input_files().unwrap();
        assert_eq!(
            inputs,
            ["object", "libfoo.so.2", "more.o"].map(std::path::PathBuf::from)
        );
        for option in [
            "link-arg=@objects",
            "link-arg=-Wl,-T,layout.ld",
            "link-arg=--version-script=map",
        ] {
            parsed.link_options = vec![option.into()];
            assert!(parsed.link_input_files().is_err());
        }
    }

    #[test]
    fn link_options_key_a_unit_that_links_instead_of_disqualifying_it() {
        // An rlib is never linked, so these options cannot change it and
        // never reach its key. A proc-macro or dylib IS linked, and
        // `-C link-arg` carries arbitrary text — a different `-L`, `-rpath`
        // or `-l` produces a different `.so`. That makes it a different
        // artifact, which is a different key, not a refusal.
        for crate_type in ["proc-macro", "dylib"] {
            let parsed = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "serde_derive",
                "--crate-type",
                crate_type,
                "--target",
                "x86_64-unknown-linux-gnu",
                "--out-dir",
                "/tmp/out",
                "-C",
                "metadata=abc123",
                "-C",
                "link-arg=-L/opt/custom/lib",
            ]))
            .expect("parser should succeed");

            assert_eq!(
                parsed.link_options_reaching_the_linker(),
                vec!["link-arg=-L/opt/custom/lib".to_owned()],
                "{crate_type} lost the link option the key needs"
            );
            assert_eq!(
                parsed.extra_codegen,
                Vec::<String>::new(),
                "{crate_type} was misfiled as custom codegen"
            );
            assert!(
                keyed(&parsed),
                "{crate_type} with a link option was refused instead of keyed"
            );
            assert!(
                keyed(&parsed),
                "{crate_type} with a link option was refused by the local cache"
            );
        }
    }

    #[test]
    fn an_rlib_never_carries_link_options_into_its_key() {
        // The options are inert for an archive rustc never links, and that
        // is where a dependency graph lives: keying on them would change
        // every existing rlib's identity for nothing.
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "serde",
            "--crate-type",
            "lib",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "link-arg=-fuse-ld=mold",
        ]))
        .expect("parser should succeed");

        assert_eq!(
            parsed.link_options,
            ["link-arg=-fuse-ld=mold".to_owned()],
            "the option was not parsed"
        );
        assert!(
            parsed.link_options_reaching_the_linker().is_empty(),
            "an rlib reported a link option as reaching the linker"
        );
        assert!(keyed(&parsed), "a mold-built rlib stopped serving");
    }
    #[test]
    fn repeated_crate_type_flags_union_into_one_identity() {
        // rustc accepts `--crate-type` more than once and cargo spells a
        // multi-type lib target that way. The compile key is computed over
        // this list, so dropping all but the last flag both lost the rlib
        // and let two different units agree on one key.
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "ffi_thing",
            "--crate-type",
            "lib",
            "--crate-type",
            "cdylib",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
        ]))
        .expect("parser should succeed");

        assert_eq!(parsed.crate_types, vec!["lib", "cdylib"]);
    }

    #[test]
    fn mixed_library_can_use_public_outputs_without_untracked_sidecars() {
        let mut parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name=ffi",
            "--crate-type=rlib,cdylib,staticlib",
            "--emit=link",
            "--out-dir=/out",
            "-Cmetadata=abc123",
            "-Clink-arg=-fuse-ld=mold",
        ]))
        .unwrap();
        let classify = |p: &ParsedRustcArgs, host| p.unit_class(Ok(test_source()), false, host);
        assert!(matches!(
            classify(&parsed, "x86_64-unknown-linux-gnu"),
            UnitClass::Keyed {
                local_only: false,
                ..
            }
        ));
        assert!(matches!(
            classify(&parsed, "x86_64-pc-windows-msvc"),
            UnitClass::Uncached(UncachedReason::UncapturedSidecar(_))
        ));
        parsed.debuginfo = Some("2".into());
        assert!(matches!(
            classify(&parsed, "aarch64-apple-darwin"),
            UnitClass::Uncached(UncachedReason::UncapturedSidecar(_))
        ));
    }

    #[test]
    fn a_lib_that_also_produces_a_cdylib_is_a_unit_that_links() {
        // Cargo compiles every crate type a lib target declares in one rustc
        // invocation, so `crate-type = ["lib", "cdylib"]` — the usual shape
        // of an FFI crate — produces the rlib stow would cache in the same
        // run that links the `.so`. The link options are not inert there, so
        // they enter the key rather than being ignored as they are for a
        // pure rlib.
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "ffi_thing",
            "--crate-type",
            "lib",
            "--crate-type",
            "cdylib",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "link-arg=-L/opt/custom/lib",
        ]))
        .expect("parser should succeed");

        assert!(parsed.produces_rlib(), "the rlib output is what is cached");
        assert!(parsed.produces_cdylib(), "cdylib output is also captured");
        assert_eq!(
            parsed.link_options_reaching_the_linker(),
            vec!["link-arg=-L/opt/custom/lib".to_owned()],
            "a lib+cdylib unit dropped the link option from its key"
        );
        assert!(
            parsed.is_restorable_artifact(),
            "mixed lib+cdylib is restorable as a local-only artifact"
        );
        assert!(matches!(
            parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
            UnitClass::Keyed {
                local_only: true,
                ..
            }
        ));

        let conflicting = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "ffi_thing",
            "--crate-type",
            "dylib",
            "--crate-type",
            "cdylib",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
        ]))
        .expect("parser should succeed");
        assert!(
            !conflicting.is_restorable_artifact(),
            "dylib+cdylib collides on the same dynamic library output path"
        );
        assert_eq!(
            conflicting.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
            UnitClass::Uncached(UncachedReason::UnrestorableCrateType(
                "dylib,cdylib".to_owned()
            ))
        );
    }

    #[test]
    fn link_flags_on_argv_key_a_unit_that_links() {
        // `-C link-arg` on argv keys only a unit that invokes the linker:
        // the proc-macro carries the option into its key; the rlib does
        // not see it at all.
        let linked = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "serde_derive",
            "--crate-type",
            "proc-macro",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "link-arg=-fuse-ld=mold",
        ]))
        .expect("parser should succeed");
        let rlib = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "serde",
            "--crate-type",
            "rlib",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
        ]))
        .expect("parser should succeed");

        assert_eq!(
            linked.link_options_reaching_the_linker(),
            vec!["link-arg=-fuse-ld=mold".to_owned()],
            "a linked unit lost the link option from its key"
        );
        assert!(keyed(&linked), "a mold-linked proc-macro stopped serving");
        assert!(
            rlib.link_options_reaching_the_linker().is_empty(),
            "an rlib took a link option into its key"
        );
        assert!(keyed(&rlib), "the rlib stopped being cacheable");
    }

    #[test]
    fn foldable_codegen_flags_key_the_unit_local_only() {
        // Foldable options key into extra-codegen: the unit stays a
        // cache unit, local-only by reach (stow#1006).
        for option in ["linker-plugin-lto", "link-dead-code=y"] {
            let parsed = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "itoa",
                "--crate-type",
                "rlib",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--out-dir",
                "/tmp/out",
                "-C",
                "metadata=abc123",
                "-C",
                option,
            ]))
            .expect("parser should succeed");

            let UnitClass::Keyed {
                ref extra_codegen, ..
            } = parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu")
            else {
                panic!("{option} should key into extra-codegen");
            };
            assert!(
                extra_codegen.contains(&format!("-C {option}")),
                "{option} lost its marking"
            );
        }

        // A `target-cpu=native` that survives the wrapper's
        // resolution is not deterministically representable —
        // uncached, never keyed.
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "target-cpu=native",
        ]))
        .expect("parser should succeed");
        assert!(!keyed(&parsed));
    }

    #[test]
    fn options_the_key_cannot_see_stay_uncached() {
        // Each of these depends on a file or a location the compile
        // key cannot see: the unit is uncached, never keyed.
        for (flag, option) in [
            ("-C", "profile-use=/tmp/merged.profdata"),
            ("-C", "profile-sample-use=/tmp/sample.prof"),
            ("-Z", "codegen-backend=cranelift"),
            ("-Z", "llvm-plugins=/tmp/plugin.so"),
            ("-Z", "temps-dir=/tmp/temps"),
            ("-Z", "split-dwarf-kind=split"),
            ("-Z", "self-profile=/tmp/profile"),
            ("-Z", "dump-mir=all"),
        ] {
            let parsed = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "itoa",
                "--crate-type",
                "rlib",
                "--out-dir",
                "/tmp/out",
                "-C",
                "metadata=abc123",
                flag,
                option,
            ]))
            .expect("parser should succeed");
            assert!(
                matches!(
                    parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
                    UnitClass::Uncached(UncachedReason::UnfoldableOption(_))
                ),
                "{flag} {option} was keyed"
            );
        }
    }

    #[test]
    fn nightly_cargo_embed_metadata_is_not_custom_codegen() {
        for spelling in ["-Z embed-metadata=no", "-Zembed-metadata=no"] {
            let mut invocation = vec![
                "--crate-name",
                "itoa",
                "--crate-type",
                "rlib",
                "--target",
                "aarch64-apple-darwin",
                "--out-dir",
                "/tmp/out",
                "-C",
                "metadata=abc123",
            ];
            invocation.extend(spelling.split(' '));
            let parsed = ParsedRustcArgs::parse(&args(&invocation)).expect("parser should succeed");

            assert_eq!(parsed.embed_metadata, Some(false));
            assert_eq!(parsed.extra_codegen, Vec::<String>::new());
            assert!(keyed(&parsed));
        }
    }

    #[test]
    fn parses_embed_metadata_yes() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-Z",
            "embed-metadata=yes",
        ]))
        .expect("parser should succeed");

        assert_eq!(parsed.embed_metadata, Some(true));
        assert_eq!(parsed.extra_codegen, Vec::<String>::new());
    }

    #[test]
    fn other_unstable_options_still_count_as_custom_codegen() {
        for spelling in ["-Z some-other-flag", "-Zsome-other-flag"] {
            let mut invocation = vec![
                "--crate-name",
                "itoa",
                "--crate-type",
                "rlib",
                "--target",
                "aarch64-apple-darwin",
                "--out-dir",
                "/tmp/out",
                "-C",
                "metadata=abc123",
            ];
            invocation.extend(spelling.split(' '));
            let parsed = ParsedRustcArgs::parse(&args(&invocation)).expect("parser should succeed");

            assert_eq!(parsed.embed_metadata, None);
            assert!(keyed(&parsed));
            assert_ne!(parsed.extra_codegen, Vec::<String>::new());
        }
    }

    #[test]
    fn malformed_embed_metadata_value_is_a_parse_error() {
        let error = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "-Z",
            "embed-metadata=banana",
        ]))
        .expect_err("malformed embed-metadata value must fail parsing");

        assert!(error.contains("invalid boolean rustc codegen value"));
    }

    #[test]
    fn accepts_common_codegen_flag_without_value() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "zerocopy_derive",
            "--crate-type",
            "proc-macro",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=pm123",
            "-C",
            "prefer-dynamic",
        ]))
        .expect("parser should succeed");

        assert!(keyed(&parsed));
        assert!(parsed.is_proc_macro());
        assert_eq!(parsed.extra_codegen, Vec::<String>::new());
    }

    #[test]
    fn unknown_codegen_flag_without_value_is_not_cacheable() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "mystery-flag",
        ]))
        .expect("parser should succeed");

        // An unknown codegen flag is byte-representable: it keys
        // into extra-codegen and the unit is local-only (stow#1006).
        assert!(keyed(&parsed));
        assert!(parsed.extra_codegen.contains(&"-C mystery-flag".to_owned()));
    }

    #[test]
    fn debug_profile_defaults_are_cacheable() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "unicode_ident",
            "--crate-type",
            "lib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=fd828ed38da2eccd",
            "-C",
            "extra-filename=-d1c4311f6644f7fa",
            "-C",
            "split-debuginfo=unpacked",
        ]))
        .expect("parser should succeed");

        assert!(keyed(&parsed));
        assert_eq!(
            parsed.extra_codegen_for("aarch64-apple-darwin"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn implicit_host_target_is_cacheable() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "byteorder",
            "--crate-type",
            "lib",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=979b12f2cebb9d65",
            "-C",
            "extra-filename=-9c7162ae9201c5e4",
        ]))
        .expect("parser should succeed");

        assert!(keyed(&parsed));
    }

    #[test]
    fn optimized_dependency_is_still_restorable_for_ci_capture() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "regex",
            "--crate-type",
            "lib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "--json",
            "diagnostic-rendered-ansi,artifacts,future-incompat",
            "-C",
            "metadata=regex123",
            "-C",
            "extra-filename=-regex123",
            "-C",
            "opt-level=3",
            "-C",
            "debug-assertions=yes",
        ]))
        .expect("parser should succeed");

        assert!(parsed.is_restorable_artifact());
        assert!(keyed(&parsed));
        assert!(parsed.requests_json_artifact_notifications());
    }

    #[test]
    fn dylib_invocation_is_cacheable_in_debug_profile() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "bevy_dylib",
            "--crate-type",
            "dylib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=dylib123",
            "-C",
            "extra-filename=-dylib123",
            "-C",
            "opt-level=0",
            "-C",
            "debug-assertions=yes",
        ]))
        .expect("parser should succeed");

        assert!(keyed(&parsed));
        assert_eq!(
            parsed
                .output_dynamic_library_path("x86_64-unknown-linux-gnu")
                .expect("dylib path")
                .expect("dynamic library output"),
            PathBuf::from("/tmp/out/libbevy_dylib-dylib123.dylib")
        );
    }

    /// A host unit — a proc macro, a `dylib` — spells no `--target`; its
    /// dynamic library takes the compiling rustc's host naming, which a
    /// mock-compile run reports as the task's runner host (stow#773).
    #[test]
    fn a_target_less_dylib_is_named_for_the_compiling_host() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pest_derive",
            "--crate-type",
            "proc-macro",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=pm123",
            "-C",
            "extra-filename=-pm123",
        ]))
        .expect("parser should succeed");

        for (host, expected) in [
            (
                "x86_64-unknown-linux-gnu",
                "/tmp/out/libpest_derive-pm123.so",
            ),
            ("x86_64-pc-windows-msvc", "/tmp/out/pest_derive-pm123.dll"),
            (
                "aarch64-apple-darwin",
                "/tmp/out/libpest_derive-pm123.dylib",
            ),
        ] {
            assert_eq!(
                parsed
                    .output_dynamic_library_path(host)
                    .expect("dylib path")
                    .expect("dynamic library output"),
                PathBuf::from(expected),
                "{host}"
            );
        }
    }

    #[test]
    fn proc_macro_metadata_output_uses_rmeta_path() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "pest_derive",
            "--crate-type",
            "proc-macro",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "--emit",
            "dep-info,metadata",
            "-C",
            "metadata=pm123",
            "-C",
            "extra-filename=-pm123",
        ]))
        .expect("parser should succeed");

        assert_eq!(
            parsed.output_rmeta_path().expect("proc-macro rmeta path"),
            PathBuf::from("/tmp/out/libpest_derive-pm123.rmeta")
        );
    }

    #[test]
    fn static_lib_crate_types_do_not_report_dynamic_library_output() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "unicode_ident",
            "--crate-type",
            "lib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "--emit",
            "dep-info,metadata,link",
            "-C",
            "metadata=lib123",
            "-C",
            "extra-filename=-lib123",
        ]))
        .expect("parser should succeed");

        assert!(parsed.produces_rlib());
        assert!(!parsed.produces_dynamic_library());
        assert_eq!(
            parsed
                .output_dynamic_library_path("aarch64-apple-darwin")
                .expect("dynamic library path"),
            None
        );
        assert_eq!(
            parsed
                .output_link_path("aarch64-apple-darwin")
                .expect("link path"),
            Some(PathBuf::from("/tmp/out/libunicode_ident-lib123.rlib"))
        );
    }

    #[test]
    fn build_script_paths_match_cargo_naming() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "build_script_build",
            "--crate-type",
            "bin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=e8a2e5854cc9f44b",
            "-C",
            "extra-filename=-fbf81822541b190b",
        ]))
        .expect("parser should succeed");

        assert!(parsed.is_build_script());
        assert_eq!(
            parsed
                .output_binary_path("aarch64-apple-darwin")
                .expect("build script output"),
            Some(PathBuf::from(
                "/tmp/out/build_script_build-fbf81822541b190b"
            ))
        );

        // Cargo's build-unit layout passes no `-C extra-filename` for a
        // build script, and runs rustc's output itself.
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "build_script_build",
            "--crate-type",
            "bin",
            "--out-dir",
            "/t/debug/build/zstd-sys/fbf81822541b190b/out",
            "-C",
            "metadata=e8a2e5854cc9f44b",
        ]))
        .expect("parser should succeed");
        assert!(parsed.is_build_script());
        assert_eq!(
            parsed
                .output_binary_path("aarch64-apple-darwin")
                .expect("build script output"),
            Some(PathBuf::from(
                "/t/debug/build/zstd-sys/fbf81822541b190b/out/build_script_build"
            ))
        );

        let custom = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "build_script_main",
            "--crate-type",
            "bin",
            "--out-dir",
            "/t/debug/build/xcb/fbf81822541b190b/out",
            "-C",
            "metadata=e8a2e5854cc9f44b",
        ]))
        .expect("parser should succeed");
        assert!(custom.is_build_script());
        assert!(custom.is_restorable_artifact());
        assert_eq!(
            custom
                .output_binary_path("aarch64-apple-darwin")
                .expect("custom build script output"),
            Some(PathBuf::from(
                "/t/debug/build/xcb/fbf81822541b190b/out/build_script_main"
            ))
        );

        let mut bin_target = custom;
        bin_target.cargo_bin_name = true;
        assert!(!bin_target.is_build_script());
        assert!(!bin_target.is_restorable_artifact());

        let empty_stem = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "build_script_",
            "--crate-type",
            "bin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=e8a2e5854cc9f44b",
        ]))
        .expect("parser should succeed");
        assert!(!empty_stem.is_build_script());
    }

    /// A build script binary is named for the host the compiling rustc
    /// reports — `.exe` on a Windows runner — not for the machine stow
    /// happens to run on (stow#773).
    #[test]
    fn a_build_script_is_named_for_the_compiling_host() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "build_script_build",
            "--crate-type",
            "bin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=e8a2e5854cc9f44b",
            "-C",
            "extra-filename=-fbf81822541b190b",
        ]))
        .expect("parser should succeed");

        assert_eq!(
            parsed
                .output_binary_path("x86_64-pc-windows-msvc")
                .expect("build script output"),
            Some(PathBuf::from(
                "/tmp/out/build_script_build-fbf81822541b190b.exe"
            ))
        );
        assert_eq!(
            parsed
                .output_binary_path("x86_64-unknown-linux-gnu")
                .expect("build script output"),
            Some(PathBuf::from(
                "/tmp/out/build_script_build-fbf81822541b190b"
            ))
        );
    }

    #[test]
    #[serial_test::serial]
    fn env_remap_rustflags_do_not_enter_the_key() {
        // `--remap-path-prefix` in env is not the invocation's: nothing
        // keys.
        unsafe {
            std::env::set_var(
                "RUSTFLAGS",
                "--remap-path-prefix=/tmp/work=stow-ci://workspace",
            );
        }
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "cfg_if",
            "--crate-type",
            "lib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=cfgif123",
        ]))
        .expect("parser should succeed");
        unsafe {
            std::env::remove_var("RUSTFLAGS");
        }

        assert!(keyed(&parsed));
        assert_eq!(parsed.extra_codegen, Vec::<String>::new());
    }

    #[test]
    #[serial_test::serial]
    fn env_link_rustflags_do_not_enter_the_key() {
        // Cargo puts env rustflags on the argv of every unit they apply
        // to — an env-only flag was not applied to this unit (a host
        // unit under --target), so keying on it would collide this unit
        // with a target unit that compiled with the flag (stow#1006).
        for value in [
            "-C link-arg=-fuse-ld=mold",
            "-Clink-arg=-fuse-ld=mold",
            "--codegen=link-arg=-fuse-ld=mold",
            "--remap-path-prefix=/tmp/work=stow-ci://workspace -C linker=clang",
        ] {
            unsafe {
                std::env::set_var("RUSTFLAGS", value);
            }
            let parsed = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "cfg_if",
                "--crate-type",
                "lib",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--out-dir",
                "/tmp/out",
                "-C",
                "metadata=cfgif123",
            ]))
            .expect("parser should succeed");
            unsafe {
                std::env::remove_var("RUSTFLAGS");
            }

            assert!(keyed(&parsed), "{value} made unit uncacheable");
            assert_eq!(
                parsed.extra_codegen,
                Vec::<String>::new(),
                "{value} entered the key without being on argv"
            );
            assert_eq!(
                parsed.link_options,
                Vec::<String>::new(),
                "{value} entered link options without being on argv"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn env_rustflags_with_link_and_codegen_do_not_enter_the_key() {
        unsafe {
            std::env::set_var(
                "RUSTFLAGS",
                "-C link-arg=-fuse-ld=mold -C target-cpu=native",
            );
        }
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "cfg_if",
            "--crate-type",
            "lib",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=cfgif123",
        ]))
        .expect("parser should succeed");
        unsafe {
            std::env::remove_var("RUSTFLAGS");
        }

        assert!(keyed(&parsed));
        assert_eq!(parsed.extra_codegen, Vec::<String>::new());
        assert_eq!(parsed.link_options, Vec::<String>::new());
    }

    #[test]
    #[serial_test::serial]
    fn env_target_cpu_native_does_not_enter_the_key() {
        unsafe {
            std::env::set_var("RUSTFLAGS", "-C target-cpu=native");
        }
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "cfg_if",
            "--crate-type",
            "lib",
            "--target",
            "aarch64-apple-darwin",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=cfgif123",
        ]))
        .expect("parser should succeed");
        unsafe {
            std::env::remove_var("RUSTFLAGS");
        }

        assert!(keyed(&parsed));
        assert_eq!(parsed.extra_codegen, Vec::<String>::new());
    }

    #[test]
    fn parses_json_artifact_requests() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "lib",
            "--out-dir",
            "/tmp/out",
            "--json=diagnostic-rendered-ansi,artifacts,future-incompat",
            "-C",
            "metadata=json123",
        ]))
        .expect("parser should succeed");

        assert!(parsed.requests_json_artifact_notifications());
        assert!(parsed.json.contains("diagnostic-rendered-ansi"));
        assert!(parsed.json.contains("future-incompat"));
    }

    #[test]
    fn parses_extern_crates() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "grep_searcher",
            "--crate-type",
            "lib",
            "--out-dir",
            "/tmp/out",
            "--extern",
            "memchr=/tmp/deps/libmemchr-aaaaaaaaaaaaaaaa.rmeta",
            "--extern=regex_automata=/tmp/deps/libregex_automata-bbbbbbbbbbbbbbbb.rmeta",
            "-C",
            "metadata=grepsearcher123",
        ]))
        .expect("parser should succeed");

        assert_eq!(parsed.extern_crates.len(), 2);
        assert_eq!(parsed.extern_crates[0].crate_name, "memchr");
        assert_eq!(
            parsed.extern_crates[0].path,
            PathBuf::from("/tmp/deps/libmemchr-aaaaaaaaaaaaaaaa.rmeta")
        );
        assert_eq!(parsed.extern_crates[1].crate_name, "regex_automata");
    }

    #[test]
    fn strip_level_is_part_of_the_profile() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "itoa",
            "--crate-type",
            "rlib",
            "--out-dir",
            "/tmp/out",
            "-C",
            "metadata=abc123",
            "-C",
            "strip=debuginfo",
        ]))
        .expect("parser should succeed");
        assert_eq!(parsed.extra_codegen, Vec::<String>::new());
        assert_eq!(parsed.strip.as_deref(), Some("debuginfo"));
        assert_eq!(
            parsed.profile().expect("profile").strip,
            StripLevel::Debuginfo
        );

        let error = ParsedRustcArgs::parse(&args(&["--crate-name", "itoa", "-C", "strip=all"]))
            .expect("parser should succeed")
            .profile()
            .expect_err("unknown strip level must fail");
        assert!(error.contains("strip"), "{error}");
    }

    #[test]
    fn parses_unused_externs_request_and_relevant_lint_flags() {
        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "repro",
            "--crate-type",
            "lib",
            "--json=diagnostic-rendered-ansi,artifacts,future-incompat,unused-externs-silent",
            "--cap-lints",
            "warn",
            "-W",
            "dead_code",
            "--force-warn=unused-crate-dependencies",
            "-Dwarnings",
        ]))
        .expect("parse rustc args");

        assert_eq!(
            parsed.unused_externs_request(),
            Some(UnusedExternsRequest {
                silent: true,
                lint_flags: vec![
                    "--cap-lints=warn".to_owned(),
                    "--force-warn=unused_crate_dependencies".to_owned(),
                    "-D=warnings".to_owned(),
                ],
            })
        );

        let non_silent = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "repro",
            "--json",
            "unused-externs",
            "-W",
            "unused_crate_dependencies",
        ]))
        .expect("parse non-silent unused-externs");
        assert_eq!(
            non_silent.unused_externs_request(),
            Some(UnusedExternsRequest {
                silent: false,
                lint_flags: vec!["-W=unused_crate_dependencies".to_owned()],
            })
        );

        let both = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "repro",
            "--json=unused-externs,unused-externs-silent",
        ]))
        .expect("parse both unused-externs modes");
        assert_eq!(
            both.unused_externs_request(),
            Some(UnusedExternsRequest {
                silent: true,
                lint_flags: Vec::new(),
            })
        );

        let absent = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "repro",
            "--json=artifacts",
            "--force-warn=unused_crate_dependencies",
        ]))
        .expect("parse without unused-externs");
        assert_eq!(absent.unused_externs_request(), None);
    }

    #[test]
    fn preserves_diagnostic_format_and_verbose_flags_in_both_spellings() {
        let spaced = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--error-format",
            "json",
            "--color",
            "always",
            "--diagnostic-width",
            "120",
            "-v",
        ]))
        .expect("parse spaced flags");
        assert_eq!(spaced.error_format.as_deref(), Some("json"));
        assert_eq!(spaced.color.as_deref(), Some("always"));
        assert_eq!(spaced.diagnostic_width.as_deref(), Some("120"));
        assert!(spaced.verbose);

        let attached = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--error-format=short",
            "--color=never",
            "--diagnostic-width=80",
            "--verbose",
        ]))
        .expect("parse attached flags");
        assert_eq!(attached.error_format.as_deref(), Some("short"));
        assert_eq!(attached.color.as_deref(), Some("never"));
        assert_eq!(attached.diagnostic_width.as_deref(), Some("80"));
        assert!(attached.verbose);

        let clippy = ParsedRustcArgs::parse(&args(&[
            "/toolchain/bin/rustc",
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata",
            "--cfg",
            "clippy",
            "-W",
            "clippy::all",
            "-D",
            "warnings",
            "--json=diagnostic-rendered-ansi,artifacts,future-incompat",
            "-C",
            "metadata=abc",
            "--out-dir",
            "/tmp/out",
            "src/lib.rs",
        ]))
        .expect("parse clippy-driver args");
        assert_eq!(clippy.unrecognized_flags, [] as [std::string::String; 0]);
        assert!(clippy.uncacheable_arg_reason().is_none());
        assert!(clippy.cfgs.contains("clippy"));
        assert_eq!(
            clippy.lint_flags,
            vec![
                ("-W".to_owned(), "clippy::all".to_owned()),
                ("-D".to_owned(), "warnings".to_owned()),
            ]
        );
    }

    #[test]
    fn strips_only_artifact_notification_json_lines_preserving_all_other_stderr() {
        assert!(is_artifact_notification_json_line(
            r#"{"$message_type":"artifact","artifact":"/tmp/a.rlib","emit":"link"}"#
        ));
        assert!(!is_artifact_notification_json_line(
            r#"{"$message_type":"unused_extern","lint_level":"warn","unused_extern_names":["dep_b"]}"#
        ));
        assert!(!is_artifact_notification_json_line(
            r#"{"$message_type":"diagnostic","message":"mentions \"artifact\" in text"}"#
        ));
        assert!(!is_artifact_notification_json_line("warning: artifact"));

        let raw = concat!(
            r#"{"$message_type":"artifact","artifact":"/old/demo.d","emit":"dep-info"}"#,
            "\n",
            r#"{"$message_type":"diagnostic","message":"unused variable"}"#,
            "\n",
            r#"{"$message_type":"unused_extern","lint_level":"warn","unused_extern_names":["dep_b"]}"#,
            "\r\n",
            r#"{"$message_type":"future_incompat","items":[]}"#,
            "\n",
            "plain warning line mentioning artifact\n",
            r#"{"$message_type":"artifact","artifact":"/old/libdemo.rmeta","emit":"metadata"}"#,
            "\r\n",
            r#"{"$message_type":"artifact","artifact":"/old/libdemo.rlib","emit":"link"}"#,
            "\n",
            "trailing without newline"
        );
        let stripped = strip_artifact_notification_lines(raw.as_bytes());
        let expected = concat!(
            r#"{"$message_type":"diagnostic","message":"unused variable"}"#,
            "\n",
            r#"{"$message_type":"unused_extern","lint_level":"warn","unused_extern_names":["dep_b"]}"#,
            "\r\n",
            r#"{"$message_type":"future_incompat","items":[]}"#,
            "\n",
            "plain warning line mentioning artifact\n",
            "trailing without newline"
        );
        assert_eq!(stripped, expected.as_bytes());
    }

    #[test]
    fn response_file_expands_lines_without_recursion_and_requires_cwd_when_relative() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rsp = dir.path().join("args.rsp");
        std::fs::write(
            &rsp,
            "--crate-name\nserde\n--crate-type=lib\n-C\nmetadata=0123456789abcdef\n--out-dir\n/tmp/out\n",
        )
        .expect("write rsp");

        std::fs::write(
            dir.path().join("spaces.rsp"),
            " leading \r\n\r\ntrailing \n",
        )
        .unwrap();
        assert_eq!(
            super::expand_response_files(&args(&["@spaces.rsp"]), Some(dir.path())).unwrap(),
            args(&[" leading ", "", "trailing "])
        );
        let rel = args(&["@args.rsp"]);
        assert!(
            ParsedRustcArgs::parse(&rel).is_err(),
            "relative @rsp without cwd must fail closed"
        );
        let parsed = ParsedRustcArgs::parse_in(&rel, Some(dir.path())).expect("parse relative rsp");
        assert_eq!(parsed.crate_name, "serde");
        assert_eq!(parsed.crate_types, vec!["lib"]);
        assert_eq!(parsed.c_metadata.as_deref(), Some("0123456789abcdef"));
        assert!(keyed(&parsed));

        // Absolute @rsp works even without cwd.
        let abs_arg = format!("@{}", rsp.display());
        let parsed_abs = ParsedRustcArgs::parse(&args(&[&abs_arg])).expect("parse abs rsp");
        assert_eq!(parsed_abs.crate_name, "serde");

        // No recursive `@` expansion: a `@nested.rsp` line stays literal and is
        // refused as an unrecognized flag (fail-closed).
        let nested = dir.path().join("nested.rsp");
        std::fs::write(&nested, "--cfg\nfoo\n").expect("write nested");
        let outer = dir.path().join("outer.rsp");
        std::fs::write(
            &outer,
            "--crate-name\nserde\n--crate-type\nlib\n-C\nmetadata=0123456789abcdef\n--out-dir\n/tmp/out\n@nested.rsp\n",
        )
        .expect("write outer");
        let outer_parsed =
            ParsedRustcArgs::parse_in(&args(&["@outer.rsp"]), Some(dir.path())).expect("parse");
        assert_eq!(
            outer_parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
            UnitClass::Uncached(UncachedReason::UnrecognizedFlag("@nested.rsp".to_owned()))
        );
        assert!(!outer_parsed.is_restorable_artifact());
    }

    #[test]
    fn fail_closed_on_unknown_and_uncacheable_flags() {
        let base = [
            "--crate-name",
            "itoa",
            "--crate-type",
            "lib",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            "/tmp/out",
        ];

        for extra in [
            &["--unknown-flag"][..],
            &["--env-set=FOO=bar"][..],
            &["-x"][..],
        ] {
            let mut argv = base.to_vec();
            argv.extend_from_slice(extra);
            let parsed = ParsedRustcArgs::parse(&args(&argv)).expect("parse");
            assert!(
                matches!(
                    parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
                    UnitClass::Uncached(UncachedReason::UnrecognizedFlag(_))
                ),
                "expected UnrecognizedFlag for {extra:?}"
            );
            assert!(!parsed.is_restorable_artifact());
        }

        for extra in [
            &["--sysroot", "/custom/sysroot"][..],
            &["--sysroot=/custom/sysroot"][..],
            &["-o", "/tmp/custom.rlib"][..],
            &["-o/tmp/custom.rlib"][..],
            &["--test"][..],
            &["--print", "cfg"][..],
            &["--print=file-names"][..],
            &["--pretty"][..],
            &["--pretty=expanded"][..],
            &["--unpretty", "expanded"][..],
            &["--unpretty=expanded"][..],
            &["--explain", "E0001"][..],
            &["--explain=E0001"][..],
            &["--help"][..],
            &["-h"][..],
            &["--version"][..],
            &["-V"][..],
            &["-vV"][..],
            &["-"][..],
        ] {
            let mut argv = base.to_vec();
            argv.extend_from_slice(extra);
            let parsed = ParsedRustcArgs::parse(&args(&argv)).expect("parse");
            assert!(
                matches!(
                    parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
                    UnitClass::Uncached(UncachedReason::UncacheableFlag(_))
                ),
                "expected UncacheableFlag for {extra:?}"
            );
            assert!(!parsed.is_restorable_artifact());
        }
    }

    #[test]
    fn bare_extern_save_temps_and_profile_are_refused_while_proc_macro_and_extern_modifiers_parse()
    {
        let base = [
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            "/tmp/out",
        ];

        // Bare --extern foo is refused; bare --extern proc_macro is allowed.
        let mut bare_argv = base.to_vec();
        bare_argv.extend_from_slice(&["--extern", "foo"]);
        let bare_parsed = ParsedRustcArgs::parse(&args(&bare_argv)).expect("parse");
        assert_eq!(
            bare_parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
            UnitClass::Uncached(UncachedReason::BareExtern("foo".to_owned()))
        );
        assert!(!bare_parsed.is_restorable_artifact());

        let proc_macro = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "serde_derive",
            "--crate-type",
            "proc-macro",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            "/tmp/out",
            "--extern",
            "proc_macro",
            "--extern",
            "force:quote=/tmp/libquote.rlib",
            "--extern",
            "noprelude:syn=/tmp/libsyn.rlib",
            "--extern",
            "priv:proc_macro2=/tmp/libpm2.rlib",
        ]))
        .expect("parse proc-macro");
        assert!(keyed(&proc_macro));
        assert!(proc_macro.is_restorable_artifact());
        assert_eq!(
            proc_macro
                .extern_crates
                .iter()
                .map(|dep| dep.crate_name.as_str())
                .collect::<Vec<_>>(),
            vec!["proc_macro2", "quote", "syn"]
        );

        // -C save-temps and -Z profile (all truthy/bare forms) are uncacheable.
        for flag in [
            ["-C", "save-temps"],
            ["-C", "save-temps=yes"],
            ["-C", "save-temps=y"],
            ["-C", "save-temps=on"],
            ["-C", "save-temps=true"],
            ["-Z", "profile"],
            ["-Z", "profile=yes"],
            ["-Z", "profile=y"],
            ["-Z", "profile=on"],
            ["-Z", "profile=true"],
        ] {
            let mut argv = base.to_vec();
            argv.extend_from_slice(&flag);
            let parsed = ParsedRustcArgs::parse(&args(&argv)).expect("parse");
            assert!(
                matches!(
                    parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
                    UnitClass::Uncached(UncachedReason::UnfoldableOption(_))
                ),
                "expected UnfoldableOption for {flag:?}"
            );
            assert!(!parsed.is_restorable_artifact());
        }
    }

    #[test]
    fn unsupported_emit_mixed_crate_types_and_custom_target_are_refused() {
        let base = [
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            "/tmp/out",
        ];

        for emit in [
            "asm",
            "llvm-ir",
            "dep-info,link,asm",
            "link=/tmp/out.rlib",
            "",
        ] {
            let mut argv = base.to_vec();
            argv.extend_from_slice(&["--emit", emit]);
            let parsed = ParsedRustcArgs::parse(&args(&argv)).expect("parse");
            assert!(
                matches!(
                    parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
                    UnitClass::Uncached(UncachedReason::UnsupportedEmit(_))
                ),
                "expected UnsupportedEmit for --emit={emit}"
            );
            assert!(!parsed.is_restorable_artifact());
        }

        let lib_bin = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            "--crate-type",
            "bin",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            "/tmp/out",
        ]))
        .expect("parse lib+bin");
        assert_eq!(
            lib_bin.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
            UnitClass::Uncached(UncachedReason::UnrestorableCrateType("lib,bin".to_owned()))
        );
        assert!(!lib_bin.is_restorable_artifact());

        for custom_json in ["/abs/custom.json", "custom.json"] {
            let mut argv = base.to_vec();
            argv.extend_from_slice(&["--target", custom_json]);
            let parsed = ParsedRustcArgs::parse(&args(&argv)).expect("parse");
            let class = parsed.unit_class(Ok(test_source()), false, custom_json);
            assert!(
                matches!(
                    class,
                    UnitClass::Keyed {
                        local_only: true,
                        ..
                    }
                ),
                "expected local-only Keyed for rlib custom json {custom_json}, got {class:?}"
            );
            assert!(parsed.is_restorable_artifact());
        }

        for bad_target in ["../escape", "dir/triple", r"dir\triple", ".", "..", ""] {
            let mut argv = base.to_vec();
            argv.extend_from_slice(&["--target", bad_target]);
            let parsed = ParsedRustcArgs::parse(&args(&argv)).expect("parse");
            assert_eq!(
                parsed.unit_class(Ok(test_source()), false, bad_target),
                UnitClass::Uncached(UncachedReason::CustomTargetJson(bad_target.to_owned())),
                "expected CustomTargetJson for {bad_target}"
            );
            assert!(!parsed.is_restorable_artifact());
        }
    }

    #[test]
    fn standard_cargo_dependency_flags_stay_public() {
        let standard = ParsedRustcArgs::parse(&args(&[
            "/usr/local/bin/rustc",
            "--crate-name",
            "serde",
            "--edition=2021",
            "src/lib.rs",
            "--error-format=json",
            "--json=diagnostic-rendered-ansi,artifacts,future-incompat,unused-externs-silent",
            "--diagnostic-width=120",
            "--color=always",
            "-v",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "embed-bitcode=no",
            "-C",
            "debuginfo=2",
            "--check-cfg",
            "cfg(docsrs,test)",
            "-C",
            "metadata=0123456789abcdef",
            "-C",
            "extra-filename=-0123456789abcdef",
            "--out-dir",
            "/tmp/out",
            "-L",
            "dependency=/tmp/out",
            "-L",
            "native=/tmp/native",
            "-L",
            "framework=/System/Library/Frameworks",
            "-l",
            "dylib=z",
            "-l",
            "static:-bundle=foo",
            "-l",
            "static:+whole-archive,-bundle=bar",
            "--cap-lints",
            "allow",
            "--force-warn=unused_crate_dependencies",
        ]))
        .expect("parse standard cargo argv");
        assert_eq!(standard.edition.as_deref(), Some("2021"));
        assert!(!standard.has_bundled_static_lib());
        assert!(!standard.has_consumer_lint_override());
        assert_eq!(
            standard.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
            UnitClass::Keyed {
                source: test_source(),
                extra_codegen: Vec::new(),
                local_only: false,
            }
        );
    }

    #[test]
    fn bundled_static_libs_consumer_lints_and_multi_metadata_route_local_only() {
        let base = [
            "--crate-name",
            "zstd_sys",
            "--crate-type",
            "lib",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            "/tmp/out",
        ];

        for lib in [
            "static=zstd",
            "static:+bundle=zstd",
            "static:+whole-archive=zstd",
            "static:-bundle,+bundle=zstd",
        ] {
            let mut argv = base.to_vec();
            argv.extend_from_slice(&["-l", lib]);
            let parsed = ParsedRustcArgs::parse(&args(&argv)).expect("parse");
            assert!(parsed.has_bundled_static_lib(), "{lib} must detect bundle");
            assert!(
                parsed
                    .unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu")
                    .source_local_only(),
                "{lib} must route local_only"
            );
        }

        // Cargo `-vv` passes `--cap-lints warn` for registry dependencies; it
        // caps all lints at `warn`, never failing compilation or changing
        // artifacts, so public cache serving remains sound.
        let mut verbose_argv = base.to_vec();
        verbose_argv.extend_from_slice(&["--cap-lints", "warn"]);
        let verbose_parsed = ParsedRustcArgs::parse(&args(&verbose_argv)).expect("parse -vv");
        assert!(!verbose_parsed.has_consumer_lint_override());
        assert!(
            !verbose_parsed
                .unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu")
                .source_local_only(),
            "--cap-lints warn must remain eligible for public cache serving"
        );

        for lint in [
            &["-D", "warnings"][..],
            &["-D", "rustc::unused_crate_dependencies"][..],
            &["-F", "unsafe_code"][..],
            &["-W", "dead_code"][..],
            &["--force-warn=dead_code"][..],
            &["--cap-lints", "deny"][..],
            &["--cap-lints", "forbid"][..],
        ] {
            let mut argv = base.to_vec();
            argv.extend_from_slice(lint);
            let parsed = ParsedRustcArgs::parse(&args(&argv)).expect("parse");
            assert!(parsed.has_consumer_lint_override(), "{lint:?}");
            assert!(
                parsed
                    .unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu")
                    .source_local_only(),
                "{lint:?} must route local_only"
            );
        }

        let qualified = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--json=unused-externs-silent",
            "-D",
            "rustc::unused-crate-dependencies",
        ]))
        .expect("parse qualified lint");
        assert_eq!(
            qualified.unused_externs_lint_flags,
            vec!["-D=unused_crate_dependencies".to_owned()]
        );

        let multi = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            "-C",
            "metadata=firsthash",
            "-C",
            "metadata=extra_tag",
            "--out-dir",
            "/tmp/out",
        ]))
        .expect("parse multi metadata");
        assert_eq!(multi.c_metadata.as_deref(), Some("firsthash"));
        assert_eq!(multi.c_metadata_values, vec!["firsthash", "extra_tag"]);
        assert_eq!(
            multi.extra_codegen_for("x86_64-unknown-linux-gnu"),
            vec!["-C metadata=extra_tag".to_owned()]
        );
        assert!(
            multi
                .unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu")
                .source_local_only()
        );
    }

    #[test]
    fn parse_bundled_static_lib_spec_and_native_search_order() {
        use super::{BundledStaticLibSpec, parse_bundled_static_lib_spec};
        assert_eq!(
            parse_bundled_static_lib_spec("static=foo"),
            Some(BundledStaticLibSpec {
                disk_name: "foo",
                verbatim: false,
            })
        );
        assert_eq!(
            parse_bundled_static_lib_spec("static:+bundle=foo"),
            Some(BundledStaticLibSpec {
                disk_name: "foo",
                verbatim: false,
            })
        );
        assert_eq!(
            parse_bundled_static_lib_spec("static:+whole-archive=foo"),
            Some(BundledStaticLibSpec {
                disk_name: "foo",
                verbatim: false,
            })
        );
        assert_eq!(
            parse_bundled_static_lib_spec("static:+bundle,+verbatim=libfoo.a"),
            Some(BundledStaticLibSpec {
                disk_name: "libfoo.a",
                verbatim: true,
            })
        );
        assert_eq!(
            parse_bundled_static_lib_spec("static:+bundle=logical:realname"),
            Some(BundledStaticLibSpec {
                disk_name: "realname",
                verbatim: false,
            })
        );
        assert_eq!(parse_bundled_static_lib_spec("static:-bundle=foo"), None);
        assert_eq!(parse_bundled_static_lib_spec("dylib=foo"), None);
        assert_eq!(parse_bundled_static_lib_spec("static="), None);
        assert_eq!(parse_bundled_static_lib_spec("static=logical:"), None);

        let parsed = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "lib",
            "-L",
            "/bare/first",
            "-L",
            "dependency=/ignored/dep",
            "-L",
            "native=/native/second",
            "-L",
            "all=/all/third",
            "--extern",
            "proc_macro",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            "/tmp/out",
        ]))
        .expect("parse");
        assert_eq!(
            parsed.native_link_search_dirs,
            vec![
                PathBuf::from("/bare/first"),
                PathBuf::from("/native/second"),
                PathBuf::from("/all/third"),
            ]
        );
        assert!(parsed.extern_proc_macro);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sidecar_rejection_and_apple_dylib_gates() {
        let parse_with = |extra: &[&str]| {
            let mut argv = vec![
                "--crate-name",
                "demo",
                "-C",
                "metadata=0123456789abcdef",
                "--out-dir",
                "/tmp/out",
                "--emit=dep-info,metadata,link",
            ];
            argv.extend_from_slice(extra);
            ParsedRustcArgs::parse(&args(&argv)).expect("parse")
        };

        // Linux: -C split-debuginfo=unpacked / packed produces uncaptured .dwo/.dwp.
        for mode in ["unpacked", "packed"] {
            let parsed = parse_with(&[
                "--crate-type",
                "lib",
                "-C",
                "debuginfo=2",
                "-C",
                &format!("split-debuginfo={mode}"),
            ]);
            assert_eq!(
                parsed.unit_class(Ok(test_source()), false, "x86_64-unknown-linux-gnu"),
                UnitClass::Uncached(UncachedReason::UncapturedSidecar(format!(
                    "split-debuginfo={mode}"
                )))
            );
        }

        // macOS: rlib with -C debuginfo=2 -C split-debuginfo=unpacked archives objects
        // inside the .rlib itself and stays cacheable.
        let mac_rlib = parse_with(&[
            "--crate-type",
            "lib",
            "-C",
            "debuginfo=2",
            "-C",
            "split-debuginfo=unpacked",
        ]);
        assert!(matches!(
            mac_rlib.unit_class(Ok(test_source()), false, "aarch64-apple-darwin"),
            UnitClass::Keyed { .. }
        ));

        // macOS: linked dylib/proc-macro with debuginfo + unpacked/packed fails closed.
        for (mode, expected) in [
            ("unpacked", "apple-split-debuginfo-unpacked"),
            ("packed", "apple-dsym"),
        ] {
            let mac_dylib_dbg = parse_with(&[
                "--crate-type",
                "dylib",
                "-C",
                "debuginfo=2",
                "-C",
                &format!("split-debuginfo={mode}"),
            ]);
            assert_eq!(
                mac_dylib_dbg.unit_class(Ok(test_source()), false, "aarch64-apple-darwin"),
                UnitClass::Uncached(UncachedReason::UncapturedSidecar(expected.to_owned()))
            );
        }

        // macOS: dylib without debuginfo (e.g. --release) or with split-debuginfo=off
        // is local-only (never public GHCR).
        let mac_dylib_rel = parse_with(&["--crate-type", "dylib"]);
        assert!(matches!(
            mac_dylib_rel.unit_class(Ok(test_source()), false, "aarch64-apple-darwin"),
            UnitClass::Keyed {
                local_only: true,
                ..
            }
        ));
        assert!(!mac_dylib_rel.has_rpath_or_install_name());
        let mac_dylib_rpath = parse_with(&["--crate-type", "dylib", "-C", "rpath"]);
        assert!(mac_dylib_rpath.has_rpath_or_install_name());

        // Windows: dylib always emits import libraries (.dll.lib/.dll.exp/.dll.a) -> refused.
        let win_dylib = parse_with(&["--crate-type", "dylib"]);
        for triple in ["x86_64-pc-windows-msvc", "x86_64-pc-windows-gnu"] {
            assert_eq!(
                win_dylib.unit_class(Ok(test_source()), false, triple),
                UnitClass::Uncached(UncachedReason::UncapturedSidecar(
                    "windows-dylib-import-lib".to_owned()
                ))
            );
        }

        // Windows MSVC: proc-macro with debuginfo=2 emits .pdb -> refused;
        // without debuginfo (Cargo's default) -> cacheable; lib/rlib with debuginfo=2 -> cacheable.
        let win_pm_dbg = parse_with(&["--crate-type", "proc-macro", "-C", "debuginfo=2"]);
        assert_eq!(
            win_pm_dbg.unit_class(Ok(test_source()), false, "x86_64-pc-windows-msvc"),
            UnitClass::Uncached(UncachedReason::UncapturedSidecar("msvc-pdb".to_owned()))
        );
        let win_pm_nodebug = parse_with(&["--crate-type", "proc-macro"]);
        assert!(matches!(
            win_pm_nodebug.unit_class(Ok(test_source()), false, "x86_64-pc-windows-msvc"),
            UnitClass::Keyed { .. }
        ));
        let win_rlib_dbg = parse_with(&["--crate-type", "lib", "-C", "debuginfo=2"]);
        assert!(matches!(
            win_rlib_dbg.unit_class(Ok(test_source()), false, "x86_64-pc-windows-msvc"),
            UnitClass::Keyed { .. }
        ));

        // Metadata-only check (`cargo check`) emits no link sidecars even on Windows dylib.
        let win_dylib_check = ParsedRustcArgs::parse(&args(&[
            "--crate-name",
            "demo",
            "--crate-type",
            "dylib",
            "--emit=dep-info,metadata",
            "-C",
            "metadata=0123456789abcdef",
            "--out-dir",
            "/tmp/out",
        ]))
        .expect("parse");
        assert!(matches!(
            win_dylib_check.unit_class(Ok(test_source()), false, "x86_64-pc-windows-msvc"),
            UnitClass::Keyed { .. }
        ));
    }
}
