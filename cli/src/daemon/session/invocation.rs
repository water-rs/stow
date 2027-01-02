//! The one door a request passes before the daemon acts on it.
//!
//! A frame's contents are the sender's word. [`VerifiedInvocation`] can
//! only be obtained from [`VerifiedInvocation::verify_plan`], so every handler
//! that takes one has seen the checks pass; a failed check is a
//! [`Refusal`] naming the field.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::daemon::wrapper::InvocationEnv;
use crate::toolchain::{BuildToolchain, InvocationDriver};

/// The request field a [`Refusal`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The executable the request names.
    Executable,
    /// The working directory the request runs in.
    Cwd,
    /// The `--out-dir` argument or the `OUT_DIR` variable the request
    /// names.
    OutDir,
}

impl std::fmt::Display for Field {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Executable => "executable",
            Self::Cwd => "cwd",
            Self::OutDir => "out-dir",
        })
    }
}

/// The directories one build writes compiler outputs under: the target
/// directory and, when cargo is configured with a separate build
/// directory, that one too. A path a request names as its output must lie
/// under one of them, so a build's roots never authorize another build's
/// paths.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OutputRoots {
    dirs: Vec<PathBuf>,
}

impl OutputRoots {
    /// The roots of a build with `target_dir` and, when it has one,
    /// `build_dir`. Both are absolute.
    #[must_use]
    pub fn new(target_dir: PathBuf, build_dir: Option<PathBuf>) -> Self {
        let mut dirs = vec![target_dir];
        dirs.extend(build_dir);
        Self { dirs }
    }

    /// The root directories, as the driver resolved them.
    #[must_use]
    pub fn dirs(&self) -> &[PathBuf] {
        &self.dirs
    }

    /// Whether `path`, written in a process running in `cwd`, lies under a
    /// root once links and `..` are resolved. The path need not exist
    /// yet: its longest existing ancestor is resolved and the rest is
    /// appended. Stats the file system.
    fn contain(&self, path: &Path, cwd: &Path) -> Result<(), String> {
        let real = resolve_lenient(&cwd.join(path))
            .map_err(|error| format!("cannot resolve {}: {error}", path.display()))?;
        self.admit(&real).map_err(|roots| {
            format!(
                "{} (resolved {}) is outside the build's target and build directories ({roots})",
                path.display(),
                real.display()
            )
        })
    }

    /// Whether `real` — a path already resolved through the file system,
    /// as [`std::fs::canonicalize`] resolves one — lies under a root
    /// resolved the same way, so two spellings of one directory compare
    /// equal: a link and its target, a Windows short name and its long
    /// name, a path with and without the `\\?\` prefix. Stats the file
    /// system.
    ///
    /// # Errors
    ///
    /// The roots as resolved, for the refusal to name, each root that
    /// cannot be resolved with its error.
    pub fn admit(&self, real: &Path) -> Result<(), String> {
        let mut resolved = Vec::with_capacity(self.dirs.len());
        for dir in &self.dirs {
            match resolve_lenient(dir) {
                Ok(root) if real.starts_with(&root) => return Ok(()),
                Ok(root) => resolved.push(root.display().to_string()),
                Err(error) => {
                    resolved.push(format!("{} (cannot resolve: {error})", dir.display()));
                }
            }
        }
        Err(resolved.join(", "))
    }
}

/// `path` with every existing ancestor resolved through the file system.
/// A tail that does not exist yet is kept as spelled and may not hold
/// `..`, which could climb out of the resolved part.
fn resolve_lenient(path: &Path) -> std::io::Result<PathBuf> {
    let mut missing = Vec::new();
    let mut head = path;
    loop {
        match head.canonicalize() {
            Ok(mut real) => {
                real.extend(missing.iter().rev());
                return Ok(real);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = head.file_name().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "a missing path holds `..` or no parent",
                    )
                })?;
                missing.push(name);
                head = head.parent().ok_or(error)?;
            }
            Err(error) => return Err(error),
        }
    }
}

/// The values of `--out-dir` in `args`, in either spelling.
fn out_dir_args(args: &[OsString]) -> Vec<&OsStr> {
    let mut found = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--out-dir" {
            found.extend(iter.next().map(OsString::as_os_str));
        } else if let Some(value) = arg.to_str().and_then(|arg| arg.strip_prefix("--out-dir=")) {
            found.push(OsStr::new(value));
        }
    }
    found
}

/// A request the session refuses to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    field: Field,
    reason: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "refused the request's {}: {}",
            self.field, self.reason
        )
    }
}

impl std::error::Error for Refusal {}

/// What the build does with a request the session refused. A refusal
/// is a contract violation between stow's own wrapper and the daemon, so
/// it is surfaced where the build is developed and survived where it is
/// used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RefusalPolicy {
    /// Answer the request as a failure and fail the build once cargo has
    /// exited, naming the field.
    FailBuild,
    /// Take no cache action for the request: the unit compiles as plain
    /// cargo would, and a one-way report or mark is dropped.
    CompileUncached,
}

impl RefusalPolicy {
    /// The policy of this build of stow: fail in a debug build, compile
    /// uncached in a release build.
    #[must_use]
    pub const fn of_this_build() -> Self {
        if cfg!(debug_assertions) {
            Self::FailBuild
        } else {
            Self::CompileUncached
        }
    }
}

/// An invocation whose fields the session has checked against the
/// build's own facts.
#[derive(Debug)]
pub struct VerifiedInvocation {
    driver: InvocationDriver,
    args: Vec<OsString>,
    original: usize,
    pub(super) lookup: crate::RustcLookup,
}

impl VerifiedInvocation {
    #[cfg(test)]
    pub async fn verify(
        toolchain: &Arc<BuildToolchain>,
        roots: Option<&OutputRoots>,
        executable: OsString,
        args: Vec<OsString>,
        env: &InvocationEnv,
    ) -> Result<Self, Refusal> {
        Self::verify_plan(toolchain, roots, executable, args.len(), args, env).await
    }

    /// Check one request's fields against the build.
    ///
    /// The executable must be the build's rustc, or the configured
    /// workspace wrapper with the build's rustc as its first argument —
    /// the shape cargo gives a workspace member. It is compared, never
    /// run: no toolchain fact comes from a request. Relative spellings
    /// resolve against the request's own working directory, and every
    /// `--out-dir` and `OUT_DIR` it names must lie under the build's
    /// `roots`; a build whose roots are unknown accepts none.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the first field that failed.
    pub(super) async fn verify_plan(
        toolchain: &Arc<BuildToolchain>,
        roots: Option<&OutputRoots>,
        executable: OsString,
        original: usize,
        args: Vec<OsString>,
        env: &InvocationEnv,
    ) -> Result<Self, Refusal> {
        let refuse = |field, reason: String| Refusal { field, reason };
        let cwd = env
            .cwd()
            .map_err(|error| refuse(Field::Cwd, error))?
            .ok_or_else(|| {
                refuse(
                    Field::Cwd,
                    "the request names no working directory".to_owned(),
                )
            })?;
        let out_dir = env
            .out_dir()
            .map_err(|error| refuse(Field::OutDir, error))?;
        let roots = roots.cloned();
        let rustc = toolchain.rustc().to_path_buf();
        let checked = {
            let toolchain = Arc::clone(toolchain);
            tokio::task::spawn_blocking(move || {
                let Some(driver) = toolchain.classify_executable(&executable, &args, &cwd) else {
                    return Err(refuse(
                        Field::Executable,
                        format!(
                            "{} is neither the build's rustc ({}) nor the configured workspace wrapper invoking it",
                            Path::new(&executable).display(),
                            rustc.display()
                        ),
                    ));
                };
                let opaque = matches!(driver, InvocationDriver::CustomWorkspaceWrapper(_));
                let prefix = usize::from(!matches!(driver, InvocationDriver::Rustc));
                let mut snapshot = None;
                let mut boundary = original;
                let is_response = |value: &OsString| value.as_encoded_bytes().starts_with(b"@");
                if args[prefix..].iter().any(is_response) {
                    // The output checks, both lookup passes and rustc must see
                    // the same contents. Keep the driver's prefix intact.
                    let expand = |part: &[OsString]| {
                        stow_types::rustc::expand_response_files(part, Some(&cwd))
                            .map_err(|reason| refuse(Field::OutDir, reason))
                    };
                    let mut verified = args[..prefix].to_vec();
                    verified.extend(expand(&args[prefix..original])?);
                    boundary = verified.len();
                    verified.extend(expand(&args[original..])?);
                    // rustc expands only one level. An inner @ moved to argv
                    // would make it read an unchecked second file.
                    if !opaque && verified[prefix..].iter().any(is_response) {
                        return Err(refuse(Field::OutDir, "nested rustc response argument".to_owned()));
                    }
                    snapshot = Some(verified);
                }
                let compiler_dirs = out_dir_args(&snapshot.as_deref().unwrap_or(&args)[prefix..]);
                let named = compiler_dirs.iter().map(PathBuf::from).chain(out_dir);
                for path in named {
                    let Some(roots) = &roots else {
                        return Err(refuse(
                            Field::OutDir,
                            format!(
                                "{} cannot be checked: the build's target directory is unknown",
                                path.display()
                            ),
                        ));
                    };
                    roots
                        .contain(&path, &cwd)
                        .map_err(|reason| refuse(Field::OutDir, reason))?;
                }
                if opaque {
                    // Custom wrappers own their argv and always run uncached.
                    return Ok((driver, args, original));
                }
                let remap = compiler_dirs.last()
                    .map(|dir| stow_types::rustc::compiler_output_remap(Path::new(dir)));
                let mut verified = snapshot.unwrap_or(args);
                verified.extend(remap);
                Ok((driver, verified, boundary))
            })
            .await
        };
        let (driver, args, original) = checked.map_err(|error| {
            refuse(
                Field::Executable,
                format!("the check did not finish: {error}"),
            )
        })??;
        Ok(Self {
            driver,
            args,
            original,
            lookup: crate::RustcLookup::default(),
        })
    }

    /// An unpacked image or incremental object has no portable archive
    /// whose DWARF we can rebase. Leave its paths to rustc. Only remove
    /// mappings the daemon added, preserving the user's flags and the
    /// closure search paths even when they use the same spelling.
    pub(super) fn keep_local_paths(&mut self) {
        let added = self.args.split_off(self.original);
        self.args.extend(
            added
                .into_iter()
                .filter(|arg| !arg.as_encoded_bytes().starts_with(b"--remap-path-prefix=")),
        );
    }

    /// Complete command arguments including the workspace driver prefix.
    pub(super) fn args(&self) -> &[OsString] {
        &self.args
    }

    /// Which compiler driver this verified invocation runs.
    #[must_use]
    pub const fn driver(&self) -> &InvocationDriver {
        &self.driver
    }

    /// The `rustc` arguments passed to the compiler: all of `args` when
    /// running `rustc` directly, or `args[1..]` (after the leading wrapped
    /// `rustc` executable) when running `clippy-driver` or another workspace
    /// wrapper.
    #[must_use]
    pub fn rustc_args(&self) -> &[OsString] {
        match &self.driver {
            InvocationDriver::Rustc => &self.args,
            InvocationDriver::ClippyDriver(_) | InvocationDriver::CustomWorkspaceWrapper(_) => {
                self.args.get(1..).unwrap_or(&[])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;
    #[cfg(unix)]
    use std::path::PathBuf;

    use super::{OutputRoots, VerifiedInvocation};
    use crate::daemon::wrapper::InvocationEnv;
    use crate::toolchain::BuildToolchain;

    /// A request running in the test's own working directory.
    fn here() -> InvocationEnv {
        InvocationEnv::in_dir(&std::env::current_dir().expect("the test's working directory"))
    }

    /// A program that records that it ran: `sentinel` exists afterwards
    /// only if something started it.
    #[cfg(unix)]
    fn tripwire(dir: &Path, name: &str, sentinel: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let program = dir.join(name);
        std::fs::write(
            &program,
            format!("#!/bin/sh\ntouch '{}'\n", sentinel.display()),
        )
        .expect("write the tripwire");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
            .expect("chmod the tripwire");
        program
    }

    #[cfg(unix)]
    fn real_rustc() -> PathBuf {
        which::which("rustc").expect("the test machine has rustc on PATH")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_builds_rustc_passes_under_any_spelling_of_the_same_file() {
        let toolchain = BuildToolchain::for_tests().await;
        let rustc = real_rustc();
        let link_dir = tempfile::tempdir().expect("link dir");
        std::os::unix::fs::symlink(
            rustc.parent().expect("rustc has a parent"),
            link_dir.path().join("bin"),
        )
        .expect("symlink the bin dir");
        for spelling in [
            OsString::from("rustc"),
            rustc.clone().into_os_string(),
            link_dir.path().join("bin").join("rustc").into_os_string(),
        ] {
            VerifiedInvocation::verify(&toolchain, None, spelling.clone(), Vec::new(), &here())
                .await
                .unwrap_or_else(|refusal| panic!("{spelling:?}: {refusal}"));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn another_executable_is_refused_naming_the_field_and_never_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sentinel = dir.path().join("ran");
        let other = tripwire(dir.path(), "rustc", &sentinel);
        let toolchain = BuildToolchain::for_tests().await;
        let refusal = VerifiedInvocation::verify(
            &toolchain,
            None,
            other.into_os_string(),
            Vec::new(),
            &here(),
        )
        .await
        .expect_err("a program that is not the build's rustc is refused");
        assert!(refusal.to_string().contains("executable"), "{refusal}");
        assert!(!sentinel.exists(), "the refused program was started");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_workspace_wrapper_passes_only_with_the_builds_rustc_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sentinel = dir.path().join("ran");
        let wrapper = tripwire(dir.path(), "wrapper", &sentinel);
        let toolchain = BuildToolchain::for_tests_with_workspace_wrapper(&wrapper).await;
        let rustc = real_rustc().into_os_string();
        let args = |first: &std::ffi::OsStr| vec![first.to_owned(), OsString::from("--crate-name")];

        VerifiedInvocation::verify(
            &toolchain,
            None,
            wrapper.clone().into_os_string(),
            args(&rustc),
            &here(),
        )
        .await
        .expect("the configured wrapper invoking the build's rustc passes");
        VerifiedInvocation::verify(
            &toolchain,
            None,
            wrapper.clone().into_os_string(),
            args(std::ffi::OsStr::new("/bin/sh")),
            &here(),
        )
        .await
        .expect_err("the wrapper invoking another program is refused");
        VerifiedInvocation::verify(
            &toolchain,
            None,
            wrapper.into_os_string(),
            Vec::new(),
            &here(),
        )
        .await
        .expect_err("the wrapper with no rustc is refused");
        assert!(!sentinel.exists(), "the wrapper was started");
    }

    /// A relative spelling is the request's own: `./rustc` names the
    /// build's rustc from the directory that holds a link to it, and
    /// names nothing from any other.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_relative_spelling_resolves_against_the_requests_cwd() {
        let toolchain = BuildToolchain::for_tests().await;
        let holder = tempfile::tempdir().expect("holder dir");
        let elsewhere = tempfile::tempdir().expect("other dir");
        std::os::unix::fs::symlink(real_rustc(), holder.path().join("rustc"))
            .expect("link the rustc");
        let spelling = OsString::from("./rustc");

        VerifiedInvocation::verify(
            &toolchain,
            None,
            spelling.clone(),
            Vec::new(),
            &InvocationEnv::in_dir(holder.path()),
        )
        .await
        .expect("the spelling resolves where the request ran");
        let refusal = VerifiedInvocation::verify(
            &toolchain,
            None,
            spelling,
            Vec::new(),
            &InvocationEnv::in_dir(elsewhere.path()),
        )
        .await
        .expect_err("the same spelling names nothing elsewhere");
        assert!(refusal.to_string().contains("executable"), "{refusal}");
    }

    #[tokio::test]
    async fn a_request_without_a_working_directory_is_refused_naming_the_field() {
        let toolchain = BuildToolchain::for_tests().await;
        let refusal = VerifiedInvocation::verify(
            &toolchain,
            None,
            OsString::from("rustc"),
            Vec::new(),
            &InvocationEnv::default(),
        )
        .await
        .expect_err("no working directory, no check");
        assert!(refusal.to_string().contains("cwd"), "{refusal}");
    }

    #[tokio::test]
    async fn an_out_dir_outside_the_target_directory_is_refused_naming_the_field() {
        let toolchain = BuildToolchain::for_tests().await;
        let target = tempfile::tempdir().expect("target dir");
        let outside = tempfile::tempdir().expect("outside dir");
        let roots = OutputRoots::new(target.path().to_path_buf(), None);
        let deps = target.path().join("debug").join("deps");
        let check = |args: Vec<OsString>, env: InvocationEnv| {
            let toolchain = &toolchain;
            let roots = &roots;
            async move {
                VerifiedInvocation::verify(
                    toolchain,
                    Some(roots),
                    OsString::from("rustc"),
                    args,
                    &env,
                )
                .await
            }
        };
        let out_dir = |dir: &Path| vec![OsString::from("--out-dir"), dir.as_os_str().to_owned()];

        // A directory that does not exist yet, under the target, passes in
        // both spellings, and so does a relative one from the target.
        let invocation = check(out_dir(&deps), here())
            .await
            .expect("under the target");
        assert_eq!(
            invocation.args().last(),
            Some(&stow_types::rustc::compiler_output_remap(&deps))
        );
        check(
            vec![OsString::from(format!("--out-dir={}", deps.display()))],
            here(),
        )
        .await
        .expect("the joined spelling");
        check(
            vec![OsString::from("--out-dir"), OsString::from("debug/deps")],
            InvocationEnv::in_dir(target.path()),
        )
        .await
        .expect("a relative spelling resolves against the request's cwd");

        for (label, args, env) in [
            ("outside", out_dir(outside.path()), here()),
            (
                "climbing out of the target",
                out_dir(&target.path().join("..").join("escape")),
                here(),
            ),
            (
                "relative to another cwd",
                vec![OsString::from("--out-dir"), OsString::from("debug/deps")],
                InvocationEnv::in_dir(outside.path()),
            ),
            (
                "the variable",
                Vec::new(),
                InvocationEnv {
                    out_dir: Some(crate::daemon::session::os_bytes::encode(
                        outside.path().as_os_str(),
                    )),
                    ..here()
                },
            ),
        ] {
            let refusal = check(args, env).await.expect_err(label);
            assert!(
                refusal.to_string().contains("out-dir"),
                "{label}: {refusal}"
            );
        }
    }

    /// With a build directory configured, the intermediate outputs live
    /// there and the target directory holds only the final ones: both
    /// are the build's.
    #[tokio::test]
    async fn the_build_directory_is_a_root_beside_the_target_directory() {
        let toolchain = BuildToolchain::for_tests().await;
        let target = tempfile::tempdir().expect("target dir");
        let build = tempfile::tempdir().expect("build dir");
        let roots = OutputRoots::new(
            target.path().to_path_buf(),
            Some(build.path().to_path_buf()),
        );
        for dir in [target.path(), build.path()] {
            VerifiedInvocation::verify(
                &toolchain,
                Some(&roots),
                OsString::from("rustc"),
                vec![
                    OsString::from("--out-dir"),
                    dir.join("debug").into_os_string(),
                ],
                &here(),
            )
            .await
            .unwrap_or_else(|refusal| panic!("{}: {refusal}", dir.display()));
        }
    }

    /// A root and an out-dir that spell one directory differently — as a
    /// caller was handed it and as the file system resolves it: a macOS
    /// temporary directory under `/var` is `/private/var/…`, a Windows one
    /// under an 8.3 short name such as `RUNNER~1` resolves to its long
    /// name behind `\\?\` — are one directory, whichever side carries
    /// which spelling.
    #[tokio::test]
    async fn a_root_and_an_out_dir_spelling_one_directory_differently_agree() {
        let toolchain = BuildToolchain::for_tests().await;
        let target = tempfile::tempdir().expect("target dir");
        let spelled = target.path().to_path_buf();
        let resolved = std::fs::canonicalize(&spelled).expect("resolve the target dir");
        for (root, out_dir) in [(&spelled, &resolved), (&resolved, &spelled)] {
            let roots = OutputRoots::new(root.clone(), None);
            VerifiedInvocation::verify(
                &toolchain,
                Some(&roots),
                OsString::from("rustc"),
                vec![
                    OsString::from("--out-dir"),
                    out_dir.join("debug").join("deps").into_os_string(),
                ],
                &here(),
            )
            .await
            .unwrap_or_else(|refusal| {
                panic!(
                    "root {} and out-dir {}: {refusal}",
                    root.display(),
                    out_dir.display()
                )
            });
        }
    }

    /// A refusal names the out-dir and the roots as they resolve, which
    /// is what the containment was decided on: a root spelled through
    /// `..` is named by the directory it is.
    #[tokio::test]
    async fn a_refusal_names_the_path_and_the_roots_as_resolved() {
        let toolchain = BuildToolchain::for_tests().await;
        let target = tempfile::tempdir().expect("target dir");
        let outside = tempfile::tempdir().expect("outside dir");
        std::fs::create_dir(target.path().join("sub")).expect("create a subdirectory");
        let roots = OutputRoots::new(target.path().join("sub").join(".."), None);
        let refusal = VerifiedInvocation::verify(
            &toolchain,
            Some(&roots),
            OsString::from("rustc"),
            vec![
                OsString::from("--out-dir"),
                outside.path().as_os_str().to_owned(),
            ],
            &here(),
        )
        .await
        .expect_err("an out-dir outside the target directory is refused")
        .to_string();
        for resolved in [target.path(), outside.path()] {
            let resolved = std::fs::canonicalize(resolved).expect("resolve the directory");
            assert!(
                refusal.contains(&resolved.display().to_string()),
                "the refusal does not name {}: {refusal}",
                resolved.display()
            );
        }
    }

    #[tokio::test]
    async fn response_contents_are_shared_by_path_checks_lookup_and_compilation() {
        let toolchain = BuildToolchain::for_tests().await;
        let work = tempfile::tempdir().unwrap();
        let roots = OutputRoots::new(work.path().to_owned(), None);
        let env = InvocationEnv::in_dir(work.path());
        let rsp = work.path().join("args.rsp");
        let requested = [
            "--crate-name",
            "verified",
            "--out-dir",
            ".",
            "--remap-path-prefix=src=caller",
        ];
        std::fs::write(&rsp, requested.join("\n")).unwrap();
        let mut unit = VerifiedInvocation::verify_plan(
            &toolchain,
            Some(&roots),
            OsString::from("rustc"),
            1,
            vec!["@args.rsp".into(), "--remap-path-prefix=src=session".into()],
            &env,
        )
        .await
        .unwrap();
        std::fs::write(&rsp, "--out-dir\n../other").unwrap();
        assert_eq!(unit.rustc_args(), unit.args());
        assert_eq!(&unit.args()[..requested.len()], &requested);
        unit.keep_local_paths();
        assert_eq!(unit.args(), &requested);
        assert_eq!(unit.rustc_args(), &requested);
    }

    #[tokio::test]
    async fn nested_response_arguments_cannot_become_another_response_file() {
        let toolchain = BuildToolchain::for_tests().await;
        let work = tempfile::tempdir().unwrap();
        std::fs::write(work.path().join("args.rsp"), "@second.rsp").unwrap();
        let refusal = VerifiedInvocation::verify(
            &toolchain,
            None,
            OsString::from("rustc"),
            vec!["@args.rsp".into()],
            &InvocationEnv::in_dir(work.path()),
        )
        .await
        .unwrap_err();
        assert!(refusal.to_string().contains("nested rustc response"));
    }

    #[tokio::test]
    async fn response_file_carrying_out_dir_outside_roots_is_refused() {
        let toolchain = BuildToolchain::for_tests().await;
        let target = tempfile::tempdir().expect("target dir");
        let outside = tempfile::tempdir().expect("outside dir");
        let work = tempfile::tempdir().expect("work dir");
        let rsp = work.path().join("args.rsp");
        std::fs::write(&rsp, format!("--out-dir\n{}\n", outside.path().display()))
            .expect("write rsp");
        let roots = OutputRoots::new(target.path().to_path_buf(), None);
        let env = InvocationEnv::in_dir(work.path());
        let refusal = VerifiedInvocation::verify(
            &toolchain,
            Some(&roots),
            OsString::from("rustc"),
            vec![OsString::from("@args.rsp")],
            &env,
        )
        .await
        .expect_err("an --out-dir inside @rsp outside the target root must be refused");
        assert!(
            refusal.to_string().contains("out-dir"),
            "unexpected refusal: {refusal}"
        );
    }
}
