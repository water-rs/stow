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
pub struct CompilerDiagnostics {
    pub source: BTreeSet<SourceDiagnostic>,
    /// False when any compiler error or non-JSON output is unclassified.
    pub complete: bool,
}

/// Every compiler error must be attributed to registry source. Collecting
/// only the recognized errors could hide a simultaneous linker, missing
/// toolchain, or wrapper failure behind an otherwise reproducible error.
pub fn source_diagnostics(
    output: &[u8],
    cargo_home: &Path,
) -> std::io::Result<CompilerDiagnostics> {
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
                    let relative = Path::new(&span.file_name).strip_prefix(&source_root).ok();
                    let source = relative.and_then(|path| {
                        let mut components = path.components();
                        components.next()?;
                        components.next()?;
                        let source = components.as_path();
                        (!source.as_os_str().is_empty()).then_some(source)
                    });
                    let Some(source) = source else {
                        evidence.complete = false;
                        continue;
                    };
                    attributed = true;
                    evidence.source.insert(SourceDiagnostic {
                        package: message.package_id.to_string(),
                        source: source.to_string_lossy().replace('\\', "/"),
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

/// A compiler diagnostic cannot hide a second failing tool. Cargo's
/// compilation summaries are expected; its other errors and the Rust
/// supervisor's `main -> Result` errors prevent a source verdict.
pub fn has_tool_failure(stderr: &[u8], diagnostics: &BTreeSet<SourceDiagnostic>) -> bool {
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

/// Cargo may relay compiler diagnostics as package warnings or in the
/// indented output of a failed build script. Keep the latter attribution
/// only inside that package's output block.
pub fn native_diagnostics(stderr: &[u8]) -> BTreeSet<SourceDiagnostic> {
    let text = String::from_utf8_lossy(stderr);
    let mut script = None;
    let mut diagnostics = BTreeSet::new();
    for line in text.lines() {
        if !line.starts_with("  ") && !line.is_empty() && line != "Caused by:" {
            script = failed_script(line);
        }
        let warning = line
            .strip_prefix("warning: ")
            .and_then(|s| s.split_once(": "));
        let attributed = warning.or_else(|| Some((script.as_deref()?, line.strip_prefix("  ")?)));
        if let Some((package, diagnostic)) = attributed
            && let Some(evidence) = native_error(package, diagnostic)
        {
            diagnostics.insert(evidence);
        }
    }
    diagnostics
}

fn native_error(package: &str, diagnostic: &str) -> Option<SourceDiagnostic> {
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
    let source = source.trim_start_matches("./");
    if source.contains(':')
        || source.is_empty()
        || Path::new(source)
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return None;
    }
    Some(SourceDiagnostic {
        package: package.to_owned(),
        source: source.to_owned(),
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

    #[test]
    fn msvc_errors_need_a_package_and_a_relative_source_location() {
        let output = b"error: failed to run custom build command for `bolero-afl v0.13.2`\n\nCaused by:\n  --- stdout\n  afl\\afl-fuzz.c(48): fatal error C1083: Cannot open include file: 'unistd.h'\n  C:\\SDK\\include\\stdio.h(3): error C1189: header\n  ..\\outside.c(1): error C1234: outside\n  LINK : fatal error LNK1181: missing\nerror: other\n  extra.c(9): error C1000: other";
        let errors = super::native_diagnostics(output);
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
        let evidence = super::native_diagnostics(b"warning: onig_sys@69.9.3: oniguruma/src/regint.h:123:10: fatal error: 'stdlib.h' file not found");
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence.first().expect("C diagnostic").line, 123);
        assert_eq!(evidence,super::native_diagnostics(b"warning: onig_sys@69.9.3: ./oniguruma/src/regint.h:123:10: fatal error: 'stdlib.h' file not found"));
        for output in [
            "error: failed to run custom build command for `onig_sys v69.9.3`",
            "warning: cc@1.0.0: file.c(1): fatal error C1001: Internal compiler error",
            "warning: cc@1.0.0: ToolNotFound: clang not found",
            "warning: cc@1.0.0: /tmp/tool.c:1:1: error: tool failed",
            "warning: cc@1.0.0: ../tool.c:1:1: error: tool failed",
            "warning: cc@1.0.0: ./../tool.c:1:1: error: tool failed",
        ] {
            assert!(super::native_diagnostics(output.as_bytes()).is_empty());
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
