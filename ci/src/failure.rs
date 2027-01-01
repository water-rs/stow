//! Compiler evidence for cache-free verification of failed builds.

use std::collections::BTreeSet;
use std::path::Path;

use cargo_metadata::{Message, diagnostic::DiagnosticLevel};
use stow_types::build_failure::SourceDiagnostic;

/// Untrusted handoff: only a fresh replay can turn this into a verified
/// failure. The lockfile bytes let the verifier reproduce the resolution.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct FailureCandidate {
    pub observation: stow_types::build_failure::CompilationFailure,
    pub lockfile: String,
}

/// Bind the untrusted handoff to one GitHub run attempt, including reruns.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct FailureReport {
    pub build: stow_types::records::BuildRun,
    pub candidate: FailureCandidate,
}

impl FailureReport {
    pub fn for_run(
        self,
        expected: stow_types::records::BuildRun,
    ) -> stow_types::error::Result<FailureCandidate> {
        verify_run(self.build, expected)?;
        Ok(self.candidate)
    }
}

fn verify_run(
    actual: stow_types::records::BuildRun,
    expected: stow_types::records::BuildRun,
) -> stow_types::error::Result<()> {
    if actual != expected {
        return Err(stow_types::stow_error!(
            "failure candidate belongs to a different run attempt"
        ));
    }
    Ok(())
}

#[derive(serde::Serialize)]
pub struct VerifiedFailureReport {
    pub build: stow_types::records::BuildRun,
    pub failure: stow_types::build_failure::VerifiedSourceFailure,
}

#[derive(Debug, PartialEq, Eq)]
struct CompilerDiagnostics {
    source: BTreeSet<SourceDiagnostic>,
    /// False when any compiler error or non-JSON output is unclassified.
    complete: bool,
}

/// Only a Cargo compilation failure with attributable evidence can be replayed.
pub fn replay_diagnostics(
    code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
    cargo_home: &Path,
) -> std::io::Result<Option<BTreeSet<SourceDiagnostic>>> {
    let compiler = source_diagnostics(stdout, cargo_home)?;
    if code != Some(101) || !compiler.complete {
        return Ok(None);
    }
    let mut diagnostics = compiler.source;
    diagnostics.extend(native_diagnostics(stderr, cargo_home));
    Ok((!diagnostics.is_empty() && !has_tool_failure(stderr, &diagnostics)).then_some(diagnostics))
}

/// Every compiler error must be attributed to registry source. Collecting
/// only the recognized errors could hide a simultaneous linker, missing
/// toolchain, or wrapper failure behind an otherwise reproducible error.
fn source_diagnostics(output: &[u8], cargo_home: &Path) -> std::io::Result<CompilerDiagnostics> {
    let source_root = cargo_home.join("registry/src");
    let mut evidence = CompilerDiagnostics {
        source: BTreeSet::new(),
        complete: true,
    };
    for message in Message::parse_stream(output) {
        match message? {
            Message::CompilerMessage(message)
                if message.message.level == DiagnosticLevel::Error =>
            {
                let diagnostic = message.message;
                let mut attributed = false;
                for span in diagnostic.spans.into_iter().filter(|span| span.is_primary) {
                    let source =
                        message
                            .package_id
                            .repr
                            .rsplit_once('#')
                            .and_then(|(_, package)| {
                                registry_source(&source_root, package, Path::new(&span.file_name))
                            });
                    let Some(source) = source else {
                        evidence.complete = false;
                        continue;
                    };
                    attributed = true;
                    evidence.source.insert(SourceDiagnostic {
                        package: message.package_id.to_string(),
                        source,
                        line: span.line_start as u64,
                        code: diagnostic.code.as_ref().map(|code| code.code.clone()),
                        message: diagnostic.message.clone(),
                    });
                }
                evidence.complete &= attributed;
            }
            Message::TextLine(line) if !line.trim().is_empty() => evidence.complete = false,
            _ => {}
        }
    }
    Ok(evidence)
}

/// Strip the registry prefix before resolving parent components. An
/// include can walk from src to include, but never out of its package.
fn registry_source(root: &Path, package: &str, file: &Path) -> Option<String> {
    let (name, version) = package.rsplit_once('@')?;
    let mut parts = file.strip_prefix(root).ok()?.components();
    let std::path::Component::Normal(_) = parts.next()? else {
        return None;
    };
    let std::path::Component::Normal(dir) = parts.next()? else {
        return None;
    };
    if dir.to_str()? != format!("{name}-{version}") {
        return None;
    }
    source_location(parts, true)
}

fn source_location(parts: std::path::Components<'_>, anchored: bool) -> Option<String> {
    use std::path::Component;
    let mut path = Vec::new();
    for part in parts {
        match part {
            Component::Normal(s) => {
                let s = s.to_str()?;
                if s.contains(':') {
                    return None;
                }
                path.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir if anchored => {
                path.pop()?;
            }
            _ => return None,
        }
    }
    (!path.is_empty()).then(|| path.join("/"))
}

/// A compiler diagnostic cannot hide a second failing tool. Cargo's
/// compilation summaries are expected; its other errors and the Rust
/// supervisor's `main -> Result` errors prevent a source verdict.
fn has_tool_failure(stderr: &[u8], diagnostics: &BTreeSet<SourceDiagnostic>) -> bool {
    String::from_utf8_lossy(stderr).lines().any(|line| {
        line.starts_with("Error:")
            || line.starts_with("thread '")
            || line.strip_prefix("error: ").is_some_and(|error| {
                !error.starts_with("could not compile `")
                    && !failed_script(line).is_some_and(|package| {
                        diagnostics.iter().any(|source| source.package == package)
                    })
            })
    })
}

fn failed_script(line: &str) -> Option<String> {
    let (name, version) = line
        .strip_prefix("error: failed to run custom build command for `")?
        .strip_suffix('`')?
        .rsplit_once(" v")?;
    Some(format!("{name}@{version}"))
}

/// Cargo prefixes script output with two spaces. Do not attribute diagnostics
/// following another top-level message to the preceding failed script.
fn script_line<'a>(script: &'a mut Option<String>, line: &'a str) -> Option<(&'a str, &'a str)> {
    if let Some(text) = line.strip_prefix("  ") {
        return Some((script.as_deref()?, text));
    }
    if !line.is_empty() && line != "Caused by:" {
        *script = failed_script(line);
    }
    None
}

/// A nested lookup only requests the dispatched package's locked metadata.
/// It provides no evidence for publication or a source-failure verdict.
pub fn missing_script_metadata(stderr: &[u8], task: &stow_types::api::BuildTaskPayload) -> bool {
    let owner = format!("{}@{}", task.crate_name, task.version);
    let mut script = None;
    String::from_utf8_lossy(stderr).lines().any(|line| {
        script_line(&mut script, line).is_some_and(|(package, message)| {
            package == owner
                && (message.contains("Updating crates.io index")
                    || message.contains("error: failed to download `")
                    || message.contains("failed to download replaced source registry `crates-io`")
                    || (message.contains("failed to download") && message.contains("crates.io"))
                    || message.contains("no matching package named"))
        })
    })
}

/// Cargo may relay compiler diagnostics as package warnings or in the
/// indented output of a failed build script. Keep the latter attribution
/// only inside that package's output block.
fn native_diagnostics(stderr: &[u8], cargo_home: &Path) -> BTreeSet<SourceDiagnostic> {
    let source_root = cargo_home.join("registry/src");
    let text = String::from_utf8_lossy(stderr);
    let mut script = None;
    let mut diagnostics = BTreeSet::new();
    for line in text.lines() {
        let output = script_line(&mut script, line);
        let warning = line
            .strip_prefix("warning: ")
            .and_then(|s| s.split_once(": "));
        let attributed = warning.or(output);
        if let Some((package, diagnostic)) = attributed
            && let Some(evidence) = native_error(package, diagnostic, &source_root)
        {
            diagnostics.insert(evidence);
        }
    }
    diagnostics
}

fn native_error(package: &str, diagnostic: &str, source_root: &Path) -> Option<SourceDiagnostic> {
    let diagnostic = diagnostic
        .strip_prefix("cargo:warning=")
        .or_else(|| diagnostic.strip_prefix("cargo::warning="))
        .unwrap_or(diagnostic);
    let (_, version) = package.rsplit_once('@')?;
    semver::Version::parse(version).ok()?;
    let (source, line, code, message) = if let Some((location, message)) = diagnostic
        .split_once(": fatal error: ")
        .or_else(|| diagnostic.split_once(": error: "))
    {
        let (file_line, column) = location.rsplit_once(':')?;
        column.parse::<u64>().ok()?;
        let (file, line) = file_line.rsplit_once(':')?;
        (file, line, None, message)
    } else {
        let (location, rest) = diagnostic
            .split_once("): fatal error ")
            .or_else(|| diagnostic.split_once("): error "))?;
        let (file, line) = location.rsplit_once('(')?;
        let (code, message) = rest.split_once(": ")?;
        // C1001 is an internal compiler error, not a source diagnosis.
        if code == "C1001"
            || code.len() != 5
            || !code.strip_prefix('C')?.bytes().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        (file, line, Some(code.to_owned()), message)
    };
    let source = source.replace('\\', "/");
    let path = Path::new(&source);
    let source = if path.has_root() {
        registry_source(source_root, package, path)?
    } else {
        source_location(path.components(), false)?
    };
    Some(SourceDiagnostic {
        package: package.to_owned(),
        source,
        line: line.parse().ok()?,
        code,
        message: message.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::source_diagnostics;

    #[test]
    fn failure_reports_reject_previous_runs_and_attempts() {
        use stow_types::records::BuildRun;
        let expected = BuildRun {
            run_id: 42,
            run_attempt: 2,
        };
        assert!(super::verify_run(expected, expected).is_ok());
        for actual in [
            BuildRun {
                run_id: 41,
                run_attempt: 2,
            },
            BuildRun {
                run_id: 42,
                run_attempt: 1,
            },
        ] {
            assert!(super::verify_run(actual, expected).is_err());
        }
    }

    #[test]
    fn source_diagnostics_cannot_hide_a_failing_tool() {
        for stderr in [
            "error: could not compile `uuid` (lib) due to 1 previous error\nError: cached bundle digest mismatch",
            "error: could not execute process `rustc` (never executed)",
            "error: the compiler unexpectedly panicked. this is a bug.",
            "thread 'main' panicked at capture.rs:10",
        ] {
            assert!(super::has_tool_failure(
                stderr.as_bytes(),
                &std::collections::BTreeSet::new()
            ));
        }
        assert!(!super::has_tool_failure(
            b"error: could not compile `uuid` (lib) due to 1 previous error",
            &std::collections::BTreeSet::new()
        ));
    }

    fn native_diagnostics(
        output: &[u8],
    ) -> std::collections::BTreeSet<stow_types::build_failure::SourceDiagnostic> {
        super::native_diagnostics(output, Path::new("/cargo"))
    }

    #[test]
    fn cargo_registry_include_replays_across_homes_and_warning_formats() {
        let output = b"warning: cxx@1.0.205: /cargo/registry/src/index/cxx-1.0.205/src/../include/cxx.h:28:10: fatal error: ranges: No such file or directory\nerror: failed to run custom build command for `cxx v1.0.205`\n\nCaused by:\n  --- stdout\n  cargo:warning=/cargo/registry/src/index/cxx-1.0.205/src/../include/cxx.h:28:10: fatal error: ranges: No such file or directory";
        let evidence = native_diagnostics(output);
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence.first().unwrap().source, "include/cxx.h");
        assert!(!super::has_tool_failure(output, &evidence));
        let replay = b"warning: cxx@1.0.205: /replay/registry/src/index/cxx-1.0.205/include/cxx.h:28:10: fatal error: ranges: No such file or directory";
        assert_eq!(
            evidence,
            super::native_diagnostics(replay, Path::new("/replay"))
        );
        let msvc = b"error: failed to run custom build command for `cxx v1.0.205`\n  cargo::warning=\\cargo\\registry\\src\\index\\cxx-1.0.205\\include\\cxx.h(28): fatal error C1083: ranges";
        assert_eq!(
            native_diagnostics(msvc).first().unwrap().source,
            "include/cxx.h"
        );
    }

    #[test]
    fn replay_requires_a_cleanly_attributed_cargo_failure() {
        let home = Path::new("/cargo");
        let warning = b"warning: cxx@1.0.205: /cargo/registry/src/index/cxx-1.0.205/include/cxx.h:28:10: fatal error: ranges";
        let replay = |code, stdout: &[u8], stderr: &[u8]| {
            super::replay_diagnostics(code, stdout, stderr, home).unwrap()
        };
        assert_eq!(
            replay(Some(101), b"", warning),
            Some(native_diagnostics(warning))
        );
        assert!(replay(None, b"", warning).is_none());
        assert!(replay(Some(1), b"", warning).is_none());
        assert!(replay(Some(101), &message("<toolchain>", "error", true), warning).is_none());
        let mut mixed = warning.to_vec();
        mixed.extend_from_slice(b"\nError: cached bundle digest mismatch");
        assert!(replay(Some(101), b"", &mixed).is_none());
    }

    #[test]
    fn registry_evidence_cannot_cross_package_boundaries() {
        for file in [
            "/cargo/registry/src/index/uuid-1.28.0/src/lib.rs",
            "/cargo/registry/src/index/other-1.29.0/src/lib.rs",
            "/cargo/registry/src/index/uuid-1.29.0/../other-1.29.0/lib.rs",
            "/cargo/registry/src/index/uuid-1.29.0/src/../../uuid-1.29.0/lib.rs",
            "/cargo/registry/src/../uuid-1.29.0/file.c",
            "/cargo/registry/src/index/uuid-1.29.0/src/..",
            "/other/registry/src/index/uuid-1.29.0/src/lib.rs",
        ] {
            let output = format!("warning: uuid@1.29.0: {file}:1:1: error: rejected");
            assert!(native_diagnostics(output.as_bytes()).is_empty(), "{file}");
            let compiler =
                source_diagnostics(&message(file, "error", true), Path::new("/cargo")).unwrap();
            assert!(!compiler.complete && compiler.source.is_empty(), "{file}");
        }
    }

    #[test]
    fn msvc_errors_need_a_package_and_a_relative_source_location() {
        let output = b"error: failed to run custom build command for `bolero-afl v0.13.2`\n\nCaused by:\n  --- stdout\n  afl\\afl-fuzz.c(48): fatal error C1083: Cannot open include file: 'unistd.h'\n  C:\\SDK\\include\\stdio.h(3): error C1189: header\n  ..\\outside.c(1): error C1234: outside\n  LINK : fatal error LNK1181: missing\nerror: other\n  extra.c(9): error C1000: other";
        let errors = native_diagnostics(output);
        assert_eq!(errors.len(), 1);
        let error = errors.first().unwrap();
        assert_eq!(error.package, "bolero-afl@0.13.2");
        assert_eq!(error.source, "afl/afl-fuzz.c");
        assert_eq!(error.line, 48);
        assert_eq!(error.code.as_deref(), Some("C1083"));
        assert!(super::has_tool_failure(output, &errors));
        let failed = b"error: failed to run custom build command for `bolero-afl v0.13.2`";
        assert!(!super::has_tool_failure(failed, &errors));
        assert!(super::has_tool_failure(
            failed,
            &std::collections::BTreeSet::new()
        ));
        assert!(super::has_tool_failure(
            b"error: failed to run custom build command for `cc v1.0.0`",
            &errors
        ));
    }

    #[test]
    fn native_source_errors_require_package_and_source_location() {
        let evidence = native_diagnostics(b"warning: onig_sys@69.9.3: oniguruma/src/regint.h:123:10: fatal error: 'stdlib.h' file not found");
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence.first().expect("C diagnostic").line, 123);
        assert_eq!(evidence,native_diagnostics(b"warning: onig_sys@69.9.3: ./oniguruma/src/regint.h:123:10: fatal error: 'stdlib.h' file not found"));
        for output in [
            "error: failed to run custom build command for `onig_sys v69.9.3`",
            "warning: cc@1.0.0: file.c(1): fatal error C1001: Internal compiler error",
            "warning: cc@1.0.0: ToolNotFound: clang not found",
            "warning: cc@1.0.0: /tmp/tool.c:1:1: error: tool failed",
            "warning: cc@1.0.0: ../tool.c:1:1: error: tool failed",
            "warning: cc@1.0.0: ./../tool.c:1:1: error: tool failed",
            "warning: cc@1.0.0: cargo::warning=/elsewhere/registry/src/index/cc-1.0.0/tool.c:1:1: error: failed",
            "warning: cc@1.0.0: cargo:warning=src/../tool.c:1:1: error: failed",
            "  cargo:warning=/cargo/registry/src/index/cc-1.0.0/tool.c:1:1: error: failed",
        ] {
            assert!(native_diagnostics(output.as_bytes()).is_empty());
        }
    }

    fn message(file: &str, level: &str, primary: bool) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "reason": "compiler-message",
            "package_id": "registry+https://github.com/rust-lang/crates.io-index#uuid@1.29.0",
            "target": {
                "kind": ["lib"], "crate_types": ["lib"], "name": "uuid",
                "src_path": "/cargo/registry/src/index/uuid-1.29.0/src/lib.rs",
                "edition": "2021", "doc": true, "doctest": true, "test": true
            },
            "message": {
                "message": "specify a source of randomness", "code": null,
                "level": level, "children": [], "rendered": null,
                "spans": [{
                    "file_name": file, "byte_start": 0, "byte_end": 1,
                    "line_start": 104, "line_end": 104,
                    "column_start": 1, "column_end": 2,
                    "is_primary": primary, "text": [], "label": null,
                    "suggested_replacement": null, "suggestion_applicability": null,
                    "expansion": null
                }]
            }
        }))
        .expect("compiler message")
    }

    #[test]
    fn registry_source_errors_are_independent_of_cargo_home() {
        let first = source_diagnostics(
            &message(
                "/cargo/registry/src/index/uuid-1.29.0/src/rng.rs",
                "error",
                true,
            ),
            Path::new("/cargo"),
        )
        .expect("diagnostics");
        let second = source_diagnostics(
            &message(
                "/replay/registry/src/index/uuid-1.29.0/src/rng.rs",
                "error",
                true,
            ),
            Path::new("/replay"),
        )
        .expect("diagnostics");
        assert_eq!(first.source.len(), 1);
        assert!(first.complete);
        assert_eq!(first, second);
        assert_eq!(
            first.source.first().expect("diagnostic").source,
            "src/rng.rs"
        );
    }

    #[test]
    fn a_source_error_does_not_hide_an_unclassified_compiler_error() {
        let mut output = message(
            "/cargo/registry/src/index/uuid-1.29.0/src/rng.rs",
            "error",
            true,
        );
        output.push(b'\n');
        output.extend(message("<toolchain>", "error", true));
        let evidence = source_diagnostics(&output, Path::new("/cargo")).expect("parse");
        assert_eq!(evidence.source.len(), 1);
        assert!(!evidence.complete);
    }

    #[test]
    fn unattributed_and_non_error_output_is_not_source_evidence() {
        for (file, level, primary) in [
            (
                "/cargo/registry/src/index/uuid-1.29.0/src/rng.rs",
                "warning",
                true,
            ),
            (
                "/cargo/registry/src/index/uuid-1.29.0/src/rng.rs",
                "error",
                false,
            ),
            ("/workspace/src/lib.rs", "error", true),
        ] {
            assert!(
                source_diagnostics(&message(file, level, primary), Path::new("/cargo"))
                    .expect("diagnostics")
                    .source
                    .is_empty()
            );
        }
        assert!(
            source_diagnostics(b"error: could not compile uuid", Path::new("/cargo"))
                .expect("diagnostics")
                .source
                .is_empty()
        );
    }
}
