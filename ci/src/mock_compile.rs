//! The mock compiler behind the `Preheat cost` lane (stow#773).
//!
//! Compiled only with the `mock-compile` feature and active only when
//! `STOW_BUILD_MOCK_COMPILE=1` reaches the capture wrapper, so no
//! production `stow-build` can stand in for rustc. Everything around the
//! compile stays the real pipeline: cargo resolves, fetches and plans the
//! unit graph, runs every phase in the sandbox and invokes the capture
//! wrapper per unit; the wrapper captures, serves consumed units from the
//! verified store and records identities. Only the step where rustc
//! turns sources into bytes is replaced: the mock writes the files that
//! invocation would have produced — at the paths cargo and the scan
//! expect, for the `--emit` kinds it asked for — and prints the
//! artifact notifications cargo's pipelining reads.
//!
//! Probes stay real. An invocation that prints (`--print`), reads its
//! source from stdin, or names no `--out-dir` is cargo or a build script
//! asking rustc a question, and its answer is read, not written to disk.
//!
//! The mock also stands in for the runner a task is dispatched to. A
//! production build runs on the runner its target's `build-crate` job
//! names, so its host units — build scripts, proc macros, the whole of a
//! host-side node — compile for that runner's host triple. One machine
//! hosting every target's builds must answer as each of those hosts: the
//! host is [`runner_host`] of the task's target — the runner mapping the
//! scheduler dispatches by — and every place a build learns its host from
//! rustc (`rustc -vV`, the target-info probes cargo sends without a
//! `--target`, the triple a target-less unit is keyed and named under)
//! answers with it. The real rustc still answers each probe, asked about
//! that triple.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use stow_types::rustc::{ParsedRustcArgs, ProcMacroDebug};

mod macro_debug;

/// The switch the local CI sets for a mock-compile run. The build stage
/// inherits it, and the sandboxed phases receive it explicitly.
pub const STOW_BUILD_MOCK_COMPILE_ENV: &str = "STOW_BUILD_MOCK_COMPILE";

/// The host triple the capture wrapper answers as — [`runner_host`] of
/// the task's target, set by the build stage on every process that
/// reaches the wrapper (the sandboxed phases, the unit-graph resolves).
/// The wrapper has no task of its own to derive it from.
pub const STOW_BUILD_MOCK_HOST_ENV: &str = "STOW_BUILD_MOCK_HOST";

/// What a build script's mock binary runs: a successful exit with no
/// `cargo:` directives, so cargo proceeds to the unit it gates. An empty
/// file is not executable, and cargo runs the build script.
const BUILD_SCRIPT_STUB: &str = "#!/bin/sh\nexit 0\n";

/// Whether this process compiles through the mock.
#[must_use]
pub fn enabled() -> bool {
    std::env::var_os(STOW_BUILD_MOCK_COMPILE_ENV).is_some_and(|value| value == "1")
}

/// The host triple a build for `target` runs on: the host of the runner
/// family `build-crate.yml` dispatches the target to
/// ([`stow_types::api::runner_family`]), the same mapping the scheduler's
/// dispatch caps and the publish validation read.
///
/// # Errors
/// Returns an error when no runner family builds `target`.
pub fn runner_host(target: &str) -> stow_types::error::Result<&'static str> {
    stow_types::api::runner_family(target)
        .map(stow_types::api::RunnerFamily::host_triple)
        .ok_or_else(|| {
            stow_types::stow_error!("mock compile: no runner family builds target {target}")
        })
}

/// The host this wrapper process answers as, from
/// [`STOW_BUILD_MOCK_HOST_ENV`] — required whenever the mock is on: a
/// wrapper that fell back to the machine's own host would key every host
/// unit under a runner the task is not dispatched to.
///
/// # Errors
/// Returns an error when the variable is unset or not UTF-8.
pub fn emulated_host() -> stow_types::error::Result<String> {
    std::env::var(STOW_BUILD_MOCK_HOST_ENV).map_err(|error| {
        stow_types::stow_error!(
            "mock compile is on but {STOW_BUILD_MOCK_HOST_ENV} is not usable: {error}"
        )
    })
}

/// A Cargo probe answered by rustc before the capture phase.
#[derive(Debug, PartialEq, Eq)]
pub enum RustcProbe {
    /// `rustc -vV`: run as asked, then report `host` as the emulated
    /// triple ([`rewrite_version_host`]).
    Version,
    /// A print or stdin probe with Cargo's target or the emulated host.
    Print(Vec<OsString>),
}

fn print_or_stdin(args: &[OsString]) -> bool {
    args.iter().any(|arg| {
        arg == "-" || arg == "--print" || arg.as_encoded_bytes().starts_with(b"--print=")
    })
}

/// A unit-graph resolve has no capture directory. Answer all probes
/// here, preserving an explicit target and supplying only a missing one.
#[must_use]
pub fn rustc_probe(args: &[OsString], host: &str) -> Option<RustcProbe> {
    if args.iter().any(|arg| arg == "-vV") {
        return Some(RustcProbe::Version);
    }
    if !print_or_stdin(args) {
        return None;
    }
    let names_target = args.iter().any(|arg| {
        arg.to_str()
            .is_some_and(|arg| arg == "--target" || arg.starts_with("--target="))
    });
    let mut probe = args.to_vec();
    if !names_target {
        probe.push(OsString::from("--target"));
        probe.push(OsString::from(host));
    }
    Some(RustcProbe::Print(probe))
}

/// `rustc -vV`'s answer with its `host:` line naming `host`.
///
/// # Errors
/// Returns an error when the output is not UTF-8 or has no `host:` line.
pub fn rewrite_version_host(stdout: &[u8], host: &str) -> stow_types::error::Result<Vec<u8>> {
    let text = std::str::from_utf8(stdout)
        .map_err(|error| stow_types::stow_error!("rustc -vV output is not UTF-8: {error}"))?;
    let mut found = false;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if line.starts_with("host: ") {
            found = true;
            out.push_str("host: ");
            out.push_str(host);
            out.push('\n');
        } else {
            out.push_str(line);
        }
    }
    if !found {
        return Err(stow_types::stow_error!("rustc -vV output has no host line"));
    }
    Ok(out.into_bytes())
}

/// The `build.rustc-wrapper` a unit-graph resolve runs under, so the
/// cargo that plans the build sees the same host the sandboxed phases'
/// cargo does: a script in `dir` that enters this executable's capture
/// wrapper with the mock switched on and `host` emulated. A resolve only
/// probes rustc, which the wrapper answers before any capture.
///
/// # Errors
/// Returns an error when the script cannot be written.
pub async fn unit_graph_wrapper(dir: &Path, host: &str) -> stow_types::error::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let path = dir.join("stow-mock-host-rustc");
    let script = format!(
        "#!/bin/sh\nexec env {STOW_BUILD_MOCK_COMPILE_ENV}=1 {STOW_BUILD_MOCK_HOST_ENV}={} {} rustc \"$@\"\n",
        shell_quote(host),
        shell_quote(&exe.to_string_lossy()),
    );
    async_fs::write(&path, script).await?;
    make_executable(&path)?;
    Ok(path)
}

/// `value` as one single-quoted POSIX shell word.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Whether `args` is a compile the mock stands in for: an input source
/// file and an `--out-dir` to write into, and nothing printed back.
fn replaces(args: &[OsString], parsed: &ParsedRustcArgs) -> bool {
    !print_or_stdin(args) && parsed.out_dir.is_some() && parsed.input_path.is_some()
}

/// The mock's answer to one rustc invocation: `None` when the mock does
/// not apply and the real rustc must run, else the stderr bytes the
/// compile emitted — the artifact notifications, one JSON line each.
///
/// # Errors
/// Returns an error when an output cannot be written, or a requested
/// output has no name the invocation determines.
pub async fn compile(
    rustc: &std::ffi::OsStr,
    args: &[OsString],
) -> stow_types::error::Result<Option<Vec<u8>>> {
    if !enabled() {
        return Ok(None);
    }
    let cwd = std::env::current_dir().ok();
    let Ok(mut parsed) = ParsedRustcArgs::parse_in(args, cwd.as_deref()) else {
        return Ok(None);
    };
    parsed.cargo_bin_name = std::env::var_os("CARGO_BIN_NAME").is_some();
    if !replaces(args, &parsed) {
        return Ok(None);
    }
    let host = emulated_host()?;
    let rustc = rustc.to_owned();
    smol::unblock(move || emit(&rustc, &parsed, &host))
        .await
        .map(Some)
}

pub fn emit(
    rustc: &std::ffi::OsStr,
    parsed: &ParsedRustcArgs,
    host: &str,
) -> stow_types::error::Result<Vec<u8>> {
    let outputs = planned_outputs(parsed, host)?;
    let mut stderr = Vec::new();
    for output in &outputs {
        write_output(output, parsed, rustc, host)?;
        if parsed.requests_json_artifact_notifications() {
            serde_json::to_writer(
                &mut stderr,
                &serde_json::json!({
                    "$message_type": "artifact",
                    "artifact": output.path,
                    "emit": output.emit,
                }),
            )?;
            stderr.push(b'\n');
        }
    }
    materialize_build_script_run_alias(parsed, host)?;
    Ok(stderr)
}

/// Restore the executable name the local cargo runs when the emulated
/// runner uses a different suffix. Both compilation and cache hits must
/// preserve the program bytes under that name.
pub fn materialize_build_script_run_alias(
    parsed: &ParsedRustcArgs,
    host: &str,
) -> stow_types::error::Result<()> {
    if let Some(alias) = build_script_run_path(parsed, host)? {
        let source = alias.path.with_file_name(format!(
            "{}{}{}",
            parsed.crate_name,
            parsed.extra_filename,
            Naming::of(host).exe_suffix,
        ));
        std::fs::copy(&source, &alias.path)?;
    }
    Ok(())
}

/// One file the invocation emits, and which `--emit` kind names it.
struct PlannedOutput {
    path: PathBuf,
    emit: &'static str,
    kind: OutputKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputKind {
    DepInfo,
    DebugLibrary(crate::object_arch::ExpectedArch),
    DebugMacro(ProcMacroDebug),
    Data,
    Executable,
}

/// Every file rustc writes for `parsed`, in rustc's emission order:
/// dep-info, metadata, then each crate type's link output.
fn planned_outputs(
    parsed: &ParsedRustcArgs,
    host: &str,
) -> stow_types::error::Result<Vec<PlannedOutput>> {
    let out_dir = parsed.out_dir.as_deref().ok_or_else(|| {
        stow_types::stow_error!("mock compile of {} has no --out-dir", parsed.crate_name)
    })?;
    let stem = format!("{}{}", parsed.crate_name, parsed.extra_filename);
    let mut outputs = Vec::new();
    if parsed.emit.contains("dep-info") {
        outputs.push(PlannedOutput {
            path: out_dir.join(format!("{stem}.d")),
            emit: "dep-info",
            kind: OutputKind::DepInfo,
        });
    }
    if parsed.emit.contains("metadata") {
        outputs.push(PlannedOutput {
            path: out_dir.join(format!("lib{stem}.rmeta")),
            emit: "metadata",
            kind: OutputKind::Data,
        });
    }
    if parsed.emits_link() {
        let target = parsed.target.as_deref().unwrap_or(host);
        let naming = Naming::of(target);
        for crate_type in &parsed.crate_types {
            let (file_name, kind) = match crate_type.as_str() {
                "lib" | "rlib" => {
                    let kind = if parsed.can_restore_debug_files(host) {
                        OutputKind::DebugLibrary(crate::object_arch::ExpectedArch::of_triple(
                            target,
                        )?)
                    } else {
                        OutputKind::Data
                    };
                    (format!("lib{stem}.rlib"), kind)
                }
                "proc-macro" => (
                    naming.dynamic(&stem),
                    parsed
                        .proc_macro_debug(host)
                        .map_or(OutputKind::Data, OutputKind::DebugMacro),
                ),
                "dylib" | "cdylib" => (naming.dynamic(&stem), OutputKind::Data),
                "staticlib" => (naming.static_lib(&stem), OutputKind::Data),
                "bin" => (
                    format!("{stem}{}", naming.exe_suffix),
                    OutputKind::Executable,
                ),
                other => {
                    return Err(stow_types::stow_error!(
                        "mock compile of {} has crate type {other} with no known output",
                        parsed.crate_name
                    ));
                }
            };
            outputs.push(PlannedOutput {
                path: out_dir.join(file_name),
                emit: "link",
                kind,
            });
        }
    }
    Ok(outputs)
}

/// Where cargo will execute a build script the mock compiled for an
/// emulated host whose executables are named differently from this
/// machine's. Cargo names a build script's outputs from the host rustc
/// reports — `build_script_build-<hash>.exe` for a Windows runner, which
/// it hard-links to `build-script-build.exe` — but runs it under the
/// executable suffix cargo itself was built with. On the runner the two
/// agree; here the stub must also sit where cargo runs it, which cargo's
/// layout names. `None` when they already agree, `parsed` is no build
/// script or names no `--out-dir`.
///
/// # Errors
///
/// The build script's `--out-dir` is no directory cargo compiles a build
/// script into.
fn build_script_run_path(
    parsed: &ParsedRustcArgs,
    host: &str,
) -> stow_types::error::Result<Option<PlannedOutput>> {
    let built_for_host = parsed.target.is_none();
    let is_build_script = parsed.is_build_script() && parsed.emits_link();
    let host_suffix = Naming::of(host).exe_suffix;
    let Some(out_dir) = parsed.out_dir.as_deref() else {
        return Ok(None);
    };
    if !built_for_host || !is_build_script || host_suffix == std::env::consts::EXE_SUFFIX {
        return Ok(None);
    }
    let unit = stow_types::cargo_layout::UnitDir::new(out_dir)
        .map_err(|error| stow_types::stow_error!("mock build script: {error}"))?;
    let mut program = unit
        .build_script_program(&parsed.crate_name)
        .ok_or_else(|| {
            stow_types::stow_error!(
                "mock build script: cargo compiles no build script into {}",
                out_dir.display()
            )
        })?
        .into_os_string();
    program.push(std::env::consts::EXE_SUFFIX);
    Ok(Some(PlannedOutput {
        path: program.into(),
        emit: "link",
        kind: OutputKind::Executable,
    }))
}

/// The platform naming rustc applies to a link output, from the unit's
/// `--target` (or the emulated host, for a unit compiled without one).
struct Naming {
    dll_prefix: &'static str,
    dll_suffix: &'static str,
    static_prefix: &'static str,
    static_suffix: &'static str,
    exe_suffix: &'static str,
}

impl Naming {
    fn of(target: &str) -> Self {
        if target.contains("-windows-") {
            Self {
                dll_prefix: "",
                dll_suffix: ".dll",
                static_prefix: "",
                static_suffix: ".lib",
                exe_suffix: ".exe",
            }
        } else if target.contains("-apple-") {
            Self {
                dll_prefix: "lib",
                dll_suffix: ".dylib",
                static_prefix: "lib",
                static_suffix: ".a",
                exe_suffix: "",
            }
        } else if target.starts_with("wasm32-") {
            Self {
                dll_prefix: "",
                dll_suffix: ".wasm",
                static_prefix: "lib",
                static_suffix: ".a",
                exe_suffix: ".wasm",
            }
        } else {
            Self {
                dll_prefix: "lib",
                dll_suffix: ".so",
                static_prefix: "lib",
                static_suffix: ".a",
                exe_suffix: "",
            }
        }
    }

    fn dynamic(&self, stem: &str) -> String {
        format!("{}{stem}{}", self.dll_prefix, self.dll_suffix)
    }

    fn static_lib(&self, stem: &str) -> String {
        format!("{}{stem}{}", self.static_prefix, self.static_suffix)
    }
}

// One codegen unit under the invocation's actual stable names.
fn codegen_unit(parsed: &ParsedRustcArgs) -> stow_types::error::Result<String> {
    let name = &parsed.crate_name;
    let suffix = &parsed.extra_filename;
    let id = parsed
        .c_metadata
        .as_deref()
        .ok_or_else(|| stow_types::stow_error!("missing metadata for mock library {name}"))?;
    Ok(format!("{name}{suffix}.{name}.{id}-cgu.0.rcgu"))
}

/// Emit the contents read by Cargo, publication and cache consumers.
fn write_output(
    output: &PlannedOutput,
    parsed: &ParsedRustcArgs,
    rustc: &std::ffi::OsStr,
    host: &str,
) -> stow_types::error::Result<()> {
    if let Some(parent) = output.path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let OutputKind::DebugMacro(format) = output.kind {
        return macro_debug::link(&output.path, parsed, rustc, host, format);
    }
    let mut file = std::fs::File::create(&output.path).map_err(|error| {
        stow_types::stow_error!("mock compile: create {}: {error}", output.path.display())
    })?;
    match output.kind {
        OutputKind::DebugLibrary(arch) => {
            file.write_all(&arch.mock_debug_archive(&codegen_unit(parsed)?)?)?;
        }
        OutputKind::DebugMacro(_) => unreachable!("linked above"),
        OutputKind::Data => {}
        OutputKind::DepInfo => {
            let input = parsed
                .input_path
                .as_deref()
                .unwrap_or_else(|| Path::new(""));
            writeln!(file, "{}: {}", output.path.display(), input.display())?;
            writeln!(file)?;
            writeln!(file, "{}:", input.display())?;
        }
        OutputKind::Executable => {
            file.write_all(BUILD_SCRIPT_STUB.as_bytes())?;
            make_executable(&output.path)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn make_executable(path: &Path) -> stow_types::error::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn make_executable(path: &Path) -> stow_types::error::Result<()> {
    Err(stow_types::stow_error!(
        "mock compile cannot write a runnable build script at {} on this platform",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use stow_types::rustc::ParsedRustcArgs;

    use super::{
        Naming, OutputKind, RustcProbe, build_script_run_path, materialize_build_script_run_alias,
        planned_outputs, replaces, rewrite_version_host, runner_host, rustc_probe,
    };

    const LINUX_HOST: &str = "x86_64-unknown-linux-gnu";

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_pipelined_lib_unit_plans_dep_info_rmeta_and_rlib() {
        let argv = args(&[
            "--crate-name",
            "serde",
            "--edition=2021",
            "src/lib.rs",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "metadata=0123456789abcdef",
            "-C",
            "extra-filename=-0123456789abcdef",
            "--out-dir",
            "/t/deps",
        ]);
        let parsed = ParsedRustcArgs::parse(&argv).expect("parse");
        assert!(replaces(&argv, &parsed));
        let outputs = planned_outputs(&parsed, LINUX_HOST).expect("plan");
        let names = outputs
            .iter()
            .map(|output| output.path.clone())
            .collect::<Vec<_>>();
        let out_dir = Path::new("/t/deps");
        assert_eq!(
            names,
            [
                out_dir.join("serde-0123456789abcdef.d"),
                out_dir.join("libserde-0123456789abcdef.rmeta"),
                out_dir.join("libserde-0123456789abcdef.rlib"),
            ]
        );
    }

    #[test]
    fn unpacked_libraries_pass_real_object_and_debug_member_checks() {
        use crate::object_arch::{ExpectedArch, check};
        use stow_types::rustc::debug_files::unpacked;
        for (target, suffix) in [
            ("aarch64-apple-darwin", ".rcgu.o"),
            ("aarch64-apple-ios", ".rcgu.o"),
            ("aarch64-apple-ios-sim", ".rcgu.o"),
            (LINUX_HOST, ".rcgu.dwo"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let mut parsed = ParsedRustcArgs::parse(&args(&[
                "--crate-name",
                "demo",
                "src/lib.rs",
                "--crate-type=lib",
                "--emit=link",
                "-Cmetadata=0123456789abcdef",
                "-Cextra-filename=-0123456789abcdef",
                "-Cdebuginfo=2",
                "-Csplit-debuginfo=unpacked",
                "--out-dir",
                root.path().to_str().unwrap(),
            ]))
            .unwrap();
            let host = runner_host(target).unwrap();
            if host != target {
                parsed.target = Some(target.to_owned());
            }
            let outputs = planned_outputs(&parsed, host).unwrap();
            let [output] = &outputs[..] else {
                panic!("one linked archive")
            };
            super::write_output(output, &parsed, "rustc".as_ref(), host).unwrap();
            let bytes = std::fs::read(&output.path).unwrap();
            let name = output.path.file_name().unwrap().to_str().unwrap();
            check(&bytes, name, ExpectedArch::of_triple(target).unwrap()).unwrap();
            let recovered = unpacked(name, &bytes, target).unwrap();
            assert_eq!(recovered.len(), 1);
            assert!(recovered.keys().next().unwrap().ends_with(suffix));
            assert!(unpacked(name, &[], target).is_err());
            assert!(unpacked("libdemo-ff00112233445566.rlib", &bytes, target).is_err());
        }
    }

    #[test]
    fn mixed_library_links_by_default() {
        let argv = args(&[
            "--crate-name=ffi",
            "src/lib.rs",
            "--crate-type=rlib,cdylib,staticlib",
            "--out-dir=/t/deps",
        ]);
        let parsed = ParsedRustcArgs::parse(&argv).unwrap();
        for target in stow_types::api::CI_TARGET_TRIPLES {
            let files = planned_outputs(&parsed, target).unwrap();
            assert!(files.iter().all(|file| file.emit == "link"));
            assert_eq!(
                files.into_iter().map(|f| f.path).collect::<Vec<_>>(),
                [
                    parsed.output_rlib_path().unwrap(),
                    parsed.output_cdylib_path(target).unwrap().unwrap(),
                    parsed.output_staticlib_path(target).unwrap().unwrap(),
                ],
                "{target}"
            );
        }
    }

    #[test]
    fn a_build_script_plans_an_executable() {
        let argv = args(&[
            "--crate-name",
            "build_script_build",
            "build.rs",
            "--crate-type",
            "bin",
            "--emit=dep-info,link",
            "-C",
            "extra-filename=-aa",
            "--out-dir",
            "/t/build/x",
        ]);
        let parsed = ParsedRustcArgs::parse(&argv).expect("parse");
        let outputs = planned_outputs(&parsed, LINUX_HOST).expect("plan");
        let link = outputs.last().expect("link output");
        assert!(link.kind == OutputKind::Executable);
        assert_eq!(link.path.parent(), Some(Path::new("/t/build/x")));
        assert!(
            link.path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("build_script_build-aa"))
        );
    }

    #[test]
    fn probes_stay_with_the_real_rustc() {
        let argv = args(&[
            "-",
            "--crate-name",
            "___",
            "--print=file-names",
            "--crate-type",
            "bin",
        ]);
        let parsed = ParsedRustcArgs::parse(&argv).expect("parse");
        assert!(!replaces(&argv, &parsed));
    }

    /// Every CI target answers as its runner family's host — the
    /// `build-crate.yml` runner map — and a target no runner builds is
    /// refused rather than given the machine's own host.
    #[test]
    fn each_ci_target_runs_on_its_runner_family_host() {
        let expected = [
            ("aarch64-apple-darwin", "aarch64-apple-darwin"),
            ("aarch64-apple-ios", "aarch64-apple-darwin"),
            ("aarch64-apple-ios-sim", "aarch64-apple-darwin"),
            ("aarch64-linux-android", LINUX_HOST),
            ("x86_64-unknown-linux-gnu", LINUX_HOST),
            ("aarch64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"),
            ("x86_64-pc-windows-msvc", "x86_64-pc-windows-msvc"),
            ("aarch64-pc-windows-msvc", "x86_64-pc-windows-msvc"),
            ("wasm32-unknown-unknown", LINUX_HOST),
        ];
        assert_eq!(
            expected.map(|(target, _)| target).as_slice(),
            stow_types::api::CI_TARGET_TRIPLES
        );
        for (target, host) in expected {
            assert_eq!(runner_host(target).expect("CI target"), host, "{target}");
        }
        assert!(runner_host("x86_64-apple-darwin").is_err());
    }

    #[test]
    fn version_probe_reports_the_emulated_host() {
        assert_eq!(
            rustc_probe(&args(&["-vV"]), LINUX_HOST),
            Some(RustcProbe::Version)
        );
        let real = b"rustc 1.99.0 (b940084d7 2026-09-28)\nbinary: rustc\nhost: aarch64-apple-darwin\nrelease: 1.99.0\n";
        let rewritten = rewrite_version_host(real, "x86_64-pc-windows-msvc").expect("rewrite");
        assert_eq!(
            String::from_utf8(rewritten).expect("utf8"),
            "rustc 1.99.0 (b940084d7 2026-09-28)\nbinary: rustc\nhost: x86_64-pc-windows-msvc\nrelease: 1.99.0\n"
        );
        assert!(rewrite_version_host(b"rustc 1.99.0\n", LINUX_HOST).is_err());
    }

    #[test]
    fn a_targetless_probe_asks_about_the_emulated_host() {
        let probe = args(&[
            "-",
            "--crate-name",
            "___",
            "--print=file-names",
            "--crate-type",
            "bin",
            "--print=cfg",
        ]);
        let Some(RustcProbe::Print(asked)) = rustc_probe(&probe, "x86_64-pc-windows-msvc") else {
            panic!("a target-less probe is a host probe");
        };
        assert_eq!(
            &asked[asked.len() - 2..],
            args(&["--target", "x86_64-pc-windows-msvc"]).as_slice()
        );
    }

    #[test]
    fn explicit_target_probes_keep_their_target_and_skip_capture() {
        for targeted in [
            args(&["-", "--print=cfg", "--target", "aarch64-apple-ios"]),
            args(&["--print", "cfg", "--target=aarch64-apple-ios"]),
        ] {
            assert_eq!(
                rustc_probe(&targeted, LINUX_HOST),
                Some(RustcProbe::Print(targeted))
            );
        }
        let compile = args(&["--crate-name", "serde", "src/lib.rs", "--out-dir", "/t"]);
        assert_eq!(rustc_probe(&compile, LINUX_HOST), None);
    }

    /// A target-less unit — a build script — is named for the emulated
    /// host, so cargo finds the `.exe` it planned for a Windows runner.
    /// A build script's compile in cargo's shared layout
    /// (`build/<package>-<hash>`, with `-C extra-filename`) and in its
    /// build-unit layout (`build/<package>/<hash>/out`, without), as
    /// `(out dir, extra-filename, the program cargo runs)` under `root`.
    fn build_script_layouts(root: &str) -> [(String, &'static str, String); 2] {
        let shared = format!("{root}/debug/build/x-0123456789abcdef");
        let unit = format!("{root}/debug/build/x/0123456789abcdef/out");
        [
            (
                shared.clone(),
                "-0123456789abcdef",
                format!("{shared}/build-script-build"),
            ),
            (unit.clone(), "", format!("{unit}/build_script_build")),
        ]
    }

    fn build_script_args(out_dir: &str, extra_filename: &str) -> Vec<OsString> {
        let mut argv = args(&[
            "--crate-name",
            "build_script_build",
            "build.rs",
            "--crate-type",
            "bin",
            "--emit=dep-info,link",
            "--out-dir",
            out_dir,
        ]);
        if !extra_filename.is_empty() {
            argv.extend(args(&["-C", &format!("extra-filename={extra_filename}")]));
        }
        argv
    }

    #[test]
    fn a_host_unit_is_named_for_the_emulated_host() {
        for (out_dir, extra_filename, program) in build_script_layouts("/t") {
            let parsed = ParsedRustcArgs::parse(&build_script_args(&out_dir, extra_filename))
                .expect("parse");
            let outputs = planned_outputs(&parsed, "x86_64-pc-windows-msvc").expect("plan");
            let link = outputs.last().expect("link output");
            assert_eq!(
                link.path,
                Path::new(&out_dir).join(format!("build_script_build{extra_filename}.exe"))
            );
            // Cargo runs it under its own executable suffix, not the
            // emulated host's: the stub sits there too.
            let run = build_script_run_path(&parsed, "x86_64-pc-windows-msvc").expect("layout");
            if std::env::consts::EXE_SUFFIX == ".exe" {
                assert!(run.is_none());
            } else {
                let run = run.expect("a run path for a foreign suffix");
                assert_eq!(run.path.to_string_lossy(), program);
                assert!(run.kind == OutputKind::Executable);
            }
            assert!(
                build_script_run_path(&parsed, LINUX_HOST)
                    .expect("layout")
                    .is_none()
                    || cfg!(windows)
            );
        }
    }

    /// A build script compiled outside cargo's layout has no run path to
    /// restore: the mock fails rather than leave cargo without its program.
    #[test]
    fn a_build_script_outside_cargos_layout_is_refused() {
        let host = if cfg!(windows) {
            LINUX_HOST
        } else {
            "x86_64-pc-windows-msvc"
        };
        for out_dir in ["/t/build/x", "/t/debug/deps"] {
            let parsed = ParsedRustcArgs::parse(&build_script_args(out_dir, "-0123456789abcdef"))
                .expect("parse");
            assert!(build_script_run_path(&parsed, host).is_err(), "{out_dir}");
        }
    }

    #[test]
    fn a_restored_build_script_keeps_its_bytes_at_cargos_run_path() {
        let host = if cfg!(windows) {
            LINUX_HOST
        } else {
            "x86_64-pc-windows-msvc"
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_str().expect("path");
        for (out_dir, extra_filename, _) in build_script_layouts(root) {
            let parsed = ParsedRustcArgs::parse(&build_script_args(&out_dir, extra_filename))
                .expect("parse");
            std::fs::create_dir_all(&out_dir).expect("out dir");
            let source = Path::new(&out_dir).join(format!(
                "build_script_build{extra_filename}{}",
                Naming::of(host).exe_suffix
            ));
            let program = b"#!/bin/sh\nexit 23\n";
            std::fs::write(&source, program).expect("restored program");
            #[cfg(unix)]
            super::make_executable(&source).expect("executable");
            materialize_build_script_run_alias(&parsed, host).expect("run alias");
            let alias = build_script_run_path(&parsed, host)
                .expect("layout")
                .expect("foreign suffix");
            assert_eq!(std::fs::read(&alias.path).expect("program bytes"), program);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_ne!(
                    std::fs::metadata(&alias.path)
                        .expect("metadata")
                        .permissions()
                        .mode()
                        & 0o111,
                    0,
                );
            }
        }
    }
}
