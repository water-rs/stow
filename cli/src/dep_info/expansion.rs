//! Observe the actual sandboxed compiler. It keeps running during lookup.
//! A hit changes ownership of Cargo's paths only after this wrapper has
//! reaped rustc. Neither a path nor an argument can distinguish a lookup
//! from an ordinary compile.
use std::ffi::OsString;
use std::io::{self, BufRead as _, BufReader, Read as _, Seek as _};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Instant;

use crate::MAX_CACHED_RUSTC_DIAGNOSTIC_BYTES as LIMIT;
use crate::daemon::client::{self, Conversation};
use crate::daemon::wrapper::{Answer, DepInfoProbed, Expansion, ExpansionOutput, Request};
use stow_types::error::{Context as _, Result};

fn emitted_metadata(line: &[u8], expected: &Path) -> bool {
    serde_json::from_slice::<crate::RustcArtifactNotification<'_>>(line).is_ok_and(|msg| {
        msg.message_type == "artifact" && msg.emit == "metadata" && msg.artifact == expected
    })
}

fn read_evidence(
    child: &mut Child,
    stderr: &mut impl io::BufRead,
    prefix: &mut Vec<u8>,
    directory: &Path,
    expansion: &Expansion,
) -> std::result::Result<(String, [u8; 32]), String> {
    let output = directory.join(expansion.output.name());
    let mut reader = stderr.take(u64::try_from(LIMIT).unwrap() + 1);
    loop {
        let start = prefix.len();
        let len = reader
            .read_until(b'\n', prefix)
            .map_err(|e| e.to_string())?;
        if len == 0 {
            // A driver may omit notifications. An image-producing command
            // must also finish before ownership can leave its linker.
            let status = child.wait().map_err(|e| e.to_string())?;
            if !status.success() {
                return Err(format!("compiler exited with {status}"));
            }
            break;
        }
        if prefix.len() > LIMIT {
            return Err("compiler diagnostics exceed the cache budget".into());
        }
        if matches!(expansion.output, ExpansionOutput::Metadata(_))
            && emitted_metadata(&prefix[start..], &output)
        {
            break;
        }
    }
    let dep_info = super::read_probe(&directory.join(&expansion.dep_info))?;
    if dep_info.is_empty() {
        return Err("empty compiler dep-info".into());
    }
    let bytes =
        std::fs::read(&output).map_err(|err| format!("read {}: {err}", output.display()))?;
    let digest = expansion
        .output
        .digest(&bytes)
        .ok_or("no usable compiler expansion evidence")?;
    Ok((dep_info, digest))
}

// A failed exchange must not strand a compiler with Cargo's inherited locks.
struct Compiler(Child);

impl Drop for Compiler {
    fn drop(&mut self) {
        if self.0.try_wait().is_ok_and(|s| s.is_none()) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

impl Compiler {
    fn stop(&mut self) -> io::Result<bool> {
        if let Some(status) = self.0.try_wait()? {
            return Ok(status.success());
        }
        // Keep stderr open until the process is reaped. Dropping it now can
        // cause SIGPIPE while the compiler is writing a final diagnostic.
        if let Err(error) = self.0.kill() {
            return self.0.try_wait()?.map(|s| s.success()).ok_or(error);
        }
        let status = self.0.wait()?;
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            Ok(status.success() || status.signal() == Some(libc::SIGKILL))
        }
        #[cfg(not(unix))]
        {
            let _ = status;
            Ok(true)
        }
    }
}

fn exchange(connection: &mut impl Conversation, request: &Request) -> Result<Answer> {
    connection
        .exchange(request)
        .map_err(stow_types::error::Error::msg)
}

/// Cargo must not see speculative diagnostics or artifact notifications.
/// The bounded prefix is replayed with the rest of the live stream on a
/// miss. A hit instead replays exactly one set of cached diagnostics.
pub fn run_expanding_compiler(
    connection: &mut impl Conversation,
    executable: &Path,
    args: &[OsString],
    directory: &Path,
    expansion: &Expansion,
) -> Result<ExitStatus> {
    let started = Instant::now();
    let prepared = crate::PreparedRustcArgs::for_spawn(executable.as_os_str(), args)
        .wrap_err("prepare rustc response file")?;
    let mut compiler = Compiler(
        Command::new(executable)
            .args(prepared.args())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .wrap_err("start expanding compiler")?,
    );
    let mut stdout = compiler.0.stdout.take().expect("piped stdout");
    let mut stderr = BufReader::new(compiler.0.stderr.take().expect("piped stderr"));
    let mut prefix = Vec::new();
    std::thread::scope(|scope| {
        let output = scope.spawn(move || -> io::Result<_> {
            let mut saved = tempfile::spooled_tempfile_in(LIMIT, directory);
            io::copy(&mut stdout, &mut saved)?;
            saved.rewind()?;
            Ok(saved)
        });
        let mut compiler = compiler;
        let evidence = read_evidence(
            &mut compiler.0,
            &mut stderr,
            &mut prefix,
            directory,
            expansion,
        );
        let probe = match evidence {
            Ok((content, hash)) => DepInfoProbed {
                dep_info: Some(content),
                expansion_sha256: Some(hash),
                error: None,
            },
            Err(error) => DepInfoProbed {
                dep_info: None,
                expansion_sha256: None,
                error: Some(error),
            },
        };
        let answer = exchange(connection, &Request::DepInfoProbed(probe))?;
        let acknowledged = matches!(answer, Answer::StopCompiler);
        if acknowledged && compiler.stop().wrap_err("stop expanding compiler")? {
            // No process can still be writing this unit when the daemon
            // receives the acknowledgment, even on a failed restore.
            let reply = exchange(connection, &Request::CompilerStopped)?;
            let decision = client::final_decision(reply).map_err(stow_types::error::Error::msg)?;
            return crate::execute_decision(connection, decision);
        }
        let verify = match answer {
            Answer::ContinueCompiler { verify_expansion } => verify_expansion,
            // The compiler failed before the request to stop it arrived.
            // Forward that failure and close without authorizing a restore.
            Answer::StopCompiler => false,
            Answer::Failed { message } => return Err(stow_types::error::Error::msg(message)),
            _ => {
                return Err(stow_types::stow_error!(
                    "unexpected expansion answer: {answer:?}"
                ));
            }
        };
        let err = crate::pipe_and_capture_stream(
            prefix.as_slice().chain(stderr),
            io::stderr().lock(),
            LIMIT,
        )
        .wrap_err("forward expanding compiler stderr")?;
        let status = compiler.0.wait().wrap_err("wait for expanding compiler")?;
        let saved = output
            .join()
            .map_err(|_| stow_types::stow_error!("stdout reader panicked"))??;
        let out = crate::pipe_and_capture_stream(saved, io::stdout().lock(), LIMIT)
            .wrap_err("forward expanding compiler stdout")?;
        if !acknowledged {
            let (diagnostics, truncated) = crate::compiler_diagnostics(out, err);
            let elapsed = started.elapsed();
            let repeated = if verify && status.success() && !truncated {
                match repeat(executable, args, directory, expansion) {
                    Ok(hash) => Some(hash),
                    Err(error) => {
                        tracing::debug!(%error, "cannot verify the compiler's expansion");
                        None
                    }
                }
            } else {
                None
            };
            connection
                .report(status.success(), elapsed, diagnostics, truncated, repeated)
                .map_err(stow_types::error::Error::msg)?;
        }
        Ok(status)
    })
}

/// Replay only for a new entry. This private output can veto a write,
/// but it never authorizes a lookup or supplies the stored artifact.
fn repeat(
    compiler: &Path,
    args: &[OsString],
    directory: &Path,
    expansion: &Expansion,
) -> std::result::Result<[u8; 32], String> {
    let scratch = tempfile::Builder::new()
        .prefix(".stow-expansion-")
        .tempdir_in(directory)
        .map_err(|e| e.to_string())?;
    let args = redirect(args, scratch.path())?;
    let prepared = crate::PreparedRustcArgs::for_spawn(compiler.as_os_str(), &args)
        .map_err(|e| e.to_string())?;
    let mut compiler = Compiler(
        Command::new(compiler)
            .args(prepared.args())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?,
    );
    let mut stderr = BufReader::new(compiler.0.stderr.take().expect("piped stderr"));
    let (_, digest) = read_evidence(
        &mut compiler.0,
        &mut stderr,
        &mut Vec::new(),
        scratch.path(),
        expansion,
    )?;
    if !compiler.stop().map_err(|e| e.to_string())? {
        return Err("independent expansion failed".to_owned());
    }
    Ok(digest)
}

fn redirect(args: &[OsString], dir: &Path) -> std::result::Result<Vec<OsString>, String> {
    let mut args = args.to_owned();
    let mut found = false;
    let mut iter = args.iter_mut();
    while let Some(arg) = iter.next() {
        if arg.as_encoded_bytes().starts_with(b"@") {
            return Err("nested response file in expansion command".into());
        }
        if arg == "--out-dir" {
            dir.as_os_str()
                .clone_into(iter.next().ok_or("missing --out-dir argument")?);
        } else if arg.as_encoded_bytes().starts_with(b"--out-dir=") {
            *arg = OsString::from("--out-dir=");
            arg.push(dir);
        } else {
            continue;
        }
        if found {
            return Err("multiple --out-dir arguments".into());
        }
        found = true;
    }
    found
        .then_some(args)
        .ok_or_else(|| "missing expansion output directory".into())
}

pub(super) fn run_source_probe(
    compiler: &Path,
    args: &[OsString],
) -> std::result::Result<(), String> {
    let prepared = crate::PreparedRustcArgs::for_spawn(compiler.as_os_str(), args)
        .map_err(|err| format!("prepare rustc probe response file: {err}"))?;
    let mut child = Compiler(
        Command::new(compiler)
            .args(prepared.args())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| format!("spawn rustc dep-info probe: {err}"))?,
    );
    let mut diagnostics = Vec::new();
    child
        .0
        .stderr
        .as_mut()
        .expect("piped stderr")
        .take(u64::try_from(LIMIT).unwrap() + 1)
        .read_to_end(&mut diagnostics)
        .map_err(|err| format!("read rustc dep-info probe: {err}"))?;
    if diagnostics.len() > LIMIT {
        return Err("rustc probe diagnostics exceed the cache budget".to_owned());
    }
    let status = child
        .0
        .wait()
        .map_err(|err| format!("wait on rustc dep-info probe: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        let snippet: String = String::from_utf8_lossy(&diagnostics)
            .chars()
            .take(240)
            .collect();
        Err(format!(
            "rustc dep-info probe failed with status {status}: {}",
            snippet.trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_changes_only_the_single_known_output_directory() {
        let change = |args: &[&str]| {
            redirect(
                &args.iter().map(OsString::from).collect::<Vec<_>>(),
                Path::new("private"),
            )
        };
        assert_eq!(
            change(&["rustc", "--out-dir", "dest", "in.rs"]).unwrap(),
            ["rustc", "--out-dir", "private", "in.rs"]
        );
        assert_eq!(
            change(&["--out-dir=dest", "in.rs"]).unwrap(),
            ["--out-dir=private", "in.rs"]
        );
        for invalid in [
            &["in.rs"][..],
            &["--out-dir"],
            &["--out-dir=a", "--out-dir", "b"],
            &["--out-dir=a", "@nested"],
        ] {
            assert!(change(invalid).is_err());
        }
    }

    #[test]
    fn expansion_rejects_metadata_followed_by_a_link_failure() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let source = dir.join("lib.rs");
        std::fs::write(&source, "pub fn value() -> u32 { 7 }").unwrap();
        let mut command = Command::new("rustc");
        if cfg!(target_os = "linux") {
            command.args(["-C", stow_types::rustc::MOLD_LINK_ARG]);
        }
        let mut child = Compiler(
            command
                .args([
                    "--crate-name=sample",
                    "--crate-type=rlib,cdylib",
                    "--emit=dep-info,metadata,link",
                    "--error-format=json",
                    "--json=artifacts",
                    "-Cmetadata=abc",
                    "-lstow_absent_expansion_test_library",
                    "--out-dir",
                ])
                .arg(dir)
                .arg(source)
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut stderr = BufReader::new(child.0.stderr.take().unwrap());
        let mut prefix = Vec::new();
        let expansion = Expansion {
            dep_info: "sample.d".into(),
            output: ExpansionOutput::Archive("libsample.rlib".into()),
        };
        let error =
            read_evidence(&mut child.0, &mut stderr, &mut prefix, dir, &expansion).unwrap_err();
        assert!(error.starts_with("compiler exited with"), "{error}");
        assert!(
            prefix
                .split(|&b| b == b'\n')
                .any(|line| emitted_metadata(line, &dir.join("libsample.rmeta"))),
            "{}",
            String::from_utf8_lossy(&prefix)
        );
    }

    #[test]
    fn expansion_stops_only_on_its_own_metadata_notification() {
        let path = Path::new("private").join("lib.rmeta");
        let mut message = crate::RustcArtifactNotification {
            message_type: "artifact",
            artifact: path.clone(),
            emit: "metadata",
        };
        let notification =
            |event: &crate::RustcArtifactNotification<'_>| serde_json::to_vec(event).unwrap();
        let valid = notification(&message);
        assert!(emitted_metadata(&valid, &path));
        assert!(!emitted_metadata(&valid[..valid.len() - 1], &path));
        assert!(!emitted_metadata(&valid, Path::new("lib.rmeta")));
        message.emit = "link";
        assert!(!emitted_metadata(&notification(&message), &path));
        message.emit = "metadata";
        message.message_type = "diagnostic";
        assert!(!emitted_metadata(&notification(&message), &path));
        assert_eq!(ExpansionOutput::Metadata(String::new()).digest(&[]), None);
        assert_eq!(
            ExpansionOutput::Dynamic(String::new()).digest(b"not an object"),
            None
        );
    }
}
