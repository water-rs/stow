//! The macOS login trigger: a `LaunchAgent` that starts `stow daemon` at
//! login and again only after a crash.
//!
//! Only `stow setup` installs it. A daemon the agent starts beside one a
//! client started finds the lock held and exits 0, which `KeepAlive`'s
//! `Crashed` condition does not treat as a crash, so launchd leaves it be.
//! Clients never ask launchd anything.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use askama::Template;
use stow_types::error::{Context, Result};

/// The agent's launchd label, and the stem of its plist's file name.
pub const LABEL: &str = "dev.waterui.stow";

/// Overrides the `launchctl` executable `stow setup` runs.
const STOW_LAUNCHCTL_ENV: &str = "STOW_LAUNCHCTL";

#[derive(Template)]
#[template(path = "launch_agent.xml")]
struct LaunchAgentPlist<'a> {
    label: &'a str,
    program: &'a str,
}

/// The agent's plist for a daemon run from `runtime_executable`.
///
/// # Errors
///
/// The executable's path is not UTF-8 or the template fails to render.
pub fn render(runtime_executable: &Path) -> Result<String> {
    let program = runtime_executable.to_str().ok_or_else(|| {
        stow_types::stow_error!(
            "the stow executable path {} is not UTF-8",
            runtime_executable.display()
        )
    })?;
    LaunchAgentPlist {
        label: LABEL,
        program,
    }
    .render()
    .map(|mut plist| {
        // The template engine drops the file's final newline; a text file
        // ends with one.
        plist.push('\n');
        plist
    })
    .wrap_err("render the launch agent plist")
}

/// The `launchctl` operations `stow setup` needs, so a test can stand in
/// for launchd.
pub trait Launchctl {
    /// Whether `launchd` in `gui/<uid>` should manage plists written into
    /// `agents_dir`. Returns `false` when `HOME` is redirected away from the
    /// user's login home (so isolated runs never overwrite or boot out the
    /// host user's live `LaunchAgents`) or when no `gui/<uid>` launchd domain
    /// exists (for example headless SSH or `sudo -u` sessions without an
    /// active Aqua login).
    fn manages_agents_dir(&self, _agents_dir: &Path, _uid: u32) -> bool {
        true
    }
    /// Whether the agent is loaded in the user's GUI domain.
    fn is_loaded(&self, uid: u32) -> Result<bool>;
    /// `launchctl bootstrap gui/<uid> <plist>`.
    fn bootstrap(&self, uid: u32, plist: &Path) -> Result<()>;
    /// `launchctl bootout gui/<uid>/<label>`.
    fn bootout(&self, uid: u32) -> Result<()>;
}

/// The real `launchctl`.
#[derive(Debug)]
pub struct SystemLaunchctl {
    program: OsString,
    label: String,
    overridden: bool,
}

impl SystemLaunchctl {
    /// `launchctl`, or the executable `STOW_LAUNCHCTL` names, targeting
    /// [`LABEL`].
    #[must_use]
    pub fn from_env() -> Self {
        Self::for_label(LABEL)
    }

    /// `launchctl`, or the executable `STOW_LAUNCHCTL` names, targeting
    /// `label`.
    #[must_use]
    pub fn for_label(label: impl Into<String>) -> Self {
        let override_bin = std::env::var_os(STOW_LAUNCHCTL_ENV);
        Self {
            overridden: override_bin.is_some(),
            program: override_bin.unwrap_or_else(|| OsString::from("launchctl")),
            label: label.into(),
        }
    }

    fn run(&self, args: &[OsString]) -> Result<std::process::Output> {
        Command::new(&self.program)
            .args(args)
            .output()
            .wrap_err_with(|| format!("run {}", self.program.to_string_lossy()))
    }

    fn checked(&self, args: &[OsString]) -> Result<()> {
        let output = self.run(args)?;
        if output.status.success() {
            return Ok(());
        }
        Err(stow_types::stow_error!(
            "{} {} failed with {}: {}",
            self.program.to_string_lossy(),
            args.first().map_or_default(|arg| arg.to_string_lossy()),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }

    fn service(&self, uid: u32) -> OsString {
        OsString::from(format!("gui/{uid}/{}", self.label))
    }
    fn has_gui_domain(&self, uid: u32) -> bool {
        let gui_domain = domain(uid);
        match self.run(&[OsString::from("print"), gui_domain.clone()]) {
            Ok(output) if output.status.success() => true,
            Ok(output) => {
                tracing::debug!(
                    domain = %gui_domain.to_string_lossy(),
                    status = %output.status,
                    stderr = %String::from_utf8_lossy(&output.stderr).trim(),
                    label = %self.label,
                    "macOS GUI launchd domain is unavailable; skipping launchctl"
                );
                false
            }
            Err(error) => {
                tracing::debug!(
                    domain = %gui_domain.to_string_lossy(),
                    error = %error,
                    label = %self.label,
                    "failed to probe macOS GUI launchd domain; skipping launchctl"
                );
                false
            }
        }
    }
}

fn domain(uid: u32) -> OsString {
    OsString::from(format!("gui/{uid}"))
}

fn passwd_home_dir(uid: u32) -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt as _;

    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    // 4 KiB covers macOS passwd entries; retry with a larger buffer on ERANGE.
    let mut buf = vec![0u8; 4096];
    let mut result = std::ptr::null_mut();
    loop {
        // SAFETY: `pwd`, `buf`, and `result` are valid pointers for `getpwuid_r`.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &raw mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 65_536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: `result` is non-null and points to initialized `pwd`.
        let dir_ptr = unsafe { (*result).pw_dir };
        if dir_ptr.is_null() {
            return None;
        }
        // SAFETY: `pw_dir` is a NUL-terminated C string inside `buf`.
        let bytes = unsafe { CStr::from_ptr(dir_ptr) }.to_bytes();
        return Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)));
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let mut tail = Vec::new();
    let mut current = path;
    while let Some(name) = current.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = current.parent() else {
            break;
        };
        current = parent;
        if let Ok(mut canonical) = std::fs::canonicalize(current) {
            for component in tail.into_iter().rev() {
                canonical.push(component);
            }
            return canonical;
        }
    }
    path.to_path_buf()
}

fn agents_dir_matches_home(agents_dir: &Path, real_home: &Path) -> bool {
    let expected = real_home.join("Library").join("LaunchAgents");
    agents_dir == expected || normalize_path(agents_dir) == normalize_path(&expected)
}

impl Launchctl for SystemLaunchctl {
    fn manages_agents_dir(&self, agents_dir: &Path, uid: u32) -> bool {
        if self.overridden {
            return true;
        }
        if let Some(real_home) = passwd_home_dir(uid)
            && !agents_dir_matches_home(agents_dir, &real_home)
        {
            tracing::debug!(
                agents_dir = %agents_dir.display(),
                real_home = %real_home.display(),
                label = %self.label,
                "LaunchAgents directory is outside the login home; skipping launchctl"
            );
            return false;
        }
        self.has_gui_domain(uid)
    }

    fn is_loaded(&self, uid: u32) -> Result<bool> {
        // `print` of an unknown service exits non-zero; that is the
        // answer, not a failure of the command.
        Ok(self
            .run(&[OsString::from("print"), self.service(uid)])?
            .status
            .success())
    }

    fn bootstrap(&self, uid: u32, plist: &Path) -> Result<()> {
        self.checked(&[
            OsString::from("bootstrap"),
            domain(uid),
            plist.as_os_str().to_owned(),
        ])
    }

    fn bootout(&self, uid: u32) -> Result<()> {
        self.checked(&[OsString::from("bootout"), self.service(uid)])
    }
}

/// What [`install`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// The plist's path.
    pub plist: PathBuf,
    /// Whether the agent was (re)loaded into launchd by this call.
    pub loaded: bool,
}

/// Write the agent's plist into `agents_dir` and load it into the user's
/// GUI domain. Running it again leaves a loaded, unchanged agent alone and
/// reloads one whose plist changed.
///
/// # Errors
///
/// The plist cannot be written or launchctl refuses it.
pub fn install(
    agents_dir: &Path,
    runtime_executable: &Path,
    uid: u32,
    launchctl: &impl Launchctl,
) -> Result<Installed> {
    if !runtime_executable.is_absolute() {
        return Err(stow_types::stow_error!(
            "the stow executable path {} must be absolute for launchd",
            runtime_executable.display()
        ));
    }
    let plist = agents_dir.join(format!("{LABEL}.plist"));
    let content = render(runtime_executable)?;
    let changed = match std::fs::read_to_string(&plist) {
        Ok(existing) => existing != content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => {
            return Err(error).wrap_err_with(|| format!("read {}", plist.display()));
        }
    };
    if changed {
        std::fs::create_dir_all(agents_dir)
            .wrap_err_with(|| format!("create {}", agents_dir.display()))?;
        std::fs::write(&plist, &content).wrap_err_with(|| format!("write {}", plist.display()))?;
    }
    if !launchctl.manages_agents_dir(agents_dir, uid) {
        return Ok(Installed {
            plist,
            loaded: false,
        });
    }
    let loaded = launchctl.is_loaded(uid)?;
    if loaded && changed {
        launchctl.bootout(uid)?;
    }
    let load = !loaded || changed;
    if load {
        launchctl.bootstrap(uid, &plist)?;
    }
    Ok(Installed {
        plist,
        loaded: load,
    })
}

/// Unload the daemon's agent if loaded and remove its plist from `agents_dir`.
/// Idempotent: returns `Ok(false)` when neither a loaded agent nor a plist was
/// present.
///
/// # Errors
///
/// Removing an existing plist fails or `launchctl bootout` fails.
pub fn uninstall(agents_dir: &Path, uid: u32, launchctl: &impl Launchctl) -> Result<bool> {
    let plist = agents_dir.join(format!("{LABEL}.plist"));
    let mut removed =
        if launchctl.manages_agents_dir(agents_dir, uid) && launchctl.is_loaded(uid)? {
            launchctl.bootout(uid)?;
            true
        } else {
            false
        };
    match std::fs::remove_file(&plist) {
        Ok(()) => removed = true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).wrap_err_with(|| format!("remove {}", plist.display()));
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use super::{Installed, Launchctl, install, render};

    const EXPECTED: &str = include_str!("../../tests/fixtures/launch_agent.plist");

    #[derive(Default)]
    struct Recorder {
        unmanaged: bool,
        loaded: bool,
        calls: RefCell<Vec<String>>,
    }

    impl Launchctl for Recorder {
        fn manages_agents_dir(&self, _agents_dir: &Path, _uid: u32) -> bool {
            !self.unmanaged
        }

        fn is_loaded(&self, uid: u32) -> stow_types::error::Result<bool> {
            self.calls.borrow_mut().push(format!("print {uid}"));
            Ok(self.loaded)
        }

        fn bootstrap(&self, uid: u32, plist: &Path) -> stow_types::error::Result<()> {
            self.calls
                .borrow_mut()
                .push(format!("bootstrap {uid} {}", plist.display()));
            Ok(())
        }

        fn bootout(&self, uid: u32) -> stow_types::error::Result<()> {
            self.calls.borrow_mut().push(format!("bootout {uid}"));
            Ok(())
        }
    }

    #[test]
    fn the_plist_is_the_agent_that_runs_the_daemon_and_restarts_only_after_a_crash() {
        assert_eq!(
            render(Path::new("/opt/stow/bin/stow-cli")).expect("render"),
            EXPECTED
        );
    }

    #[test]
    fn a_path_is_escaped_into_the_plist() {
        let plist = render(Path::new("/Users/a&b/<stow>")).expect("render");
        assert!(plist.contains("/Users/a&#38;b/&#60;stow&#62;"), "{plist}");
    }

    #[test]
    fn install_writes_into_the_given_directory_and_bootstraps_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agents = dir.path().join("Library/LaunchAgents");
        let exe = PathBuf::from("/opt/stow/bin/stow-cli");
        let launchctl = Recorder::default();

        let installed = install(&agents, &exe, 501, &launchctl).expect("install");
        let plist = agents.join("dev.waterui.stow.plist");
        assert_eq!(
            installed,
            Installed {
                plist: plist.clone(),
                loaded: true
            }
        );
        assert_eq!(std::fs::read_to_string(&plist).expect("plist"), EXPECTED);
        assert_eq!(
            *launchctl.calls.borrow(),
            vec![
                "print 501".to_owned(),
                format!("bootstrap 501 {}", plist.display())
            ]
        );
    }

    #[test]
    fn a_loaded_unchanged_agent_is_left_alone_and_a_changed_one_reloaded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = PathBuf::from("/opt/stow/bin/stow-cli");
        install(dir.path(), &exe, 501, &Recorder::default()).expect("first install");

        let loaded = Recorder {
            loaded: true,
            ..Recorder::default()
        };
        let again = install(dir.path(), &exe, 501, &loaded).expect("second install");
        assert!(!again.loaded);
        assert_eq!(*loaded.calls.borrow(), vec!["print 501".to_owned()]);

        let moved = Recorder {
            loaded: true,
            ..Recorder::default()
        };
        let other = PathBuf::from("/opt/stow/bin/stow");
        let reloaded = install(dir.path(), &other, 501, &moved).expect("moved install");
        assert!(reloaded.loaded);
        assert_eq!(
            *moved.calls.borrow(),
            vec![
                "print 501".to_owned(),
                "bootout 501".to_owned(),
                format!("bootstrap 501 {}", reloaded.plist.display())
            ]
        );
    }

    #[test]
    fn a_relative_executable_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            install(dir.path(), Path::new("stow"), 501, &Recorder::default()).is_err(),
            "launchd runs from `/`, so a relative path would name nothing"
        );
    }

    #[test]
    fn isolated_agents_dir_writes_and_removes_plist_without_calling_launchctl() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agents = dir.path().join("Library/LaunchAgents");
        let exe = PathBuf::from("/opt/stow/bin/stow-cli");
        let launchctl = Recorder {
            unmanaged: true,
            loaded: true,
            ..Recorder::default()
        };

        let installed = install(&agents, &exe, 501, &launchctl).expect("install");
        assert!(!installed.loaded);
        assert!(installed.plist.is_file());
        assert!(launchctl.calls.borrow().is_empty());

        assert!(super::uninstall(&agents, 501, &launchctl).expect("uninstall"));
        assert!(!installed.plist.exists());
        assert!(launchctl.calls.borrow().is_empty());
    }

    #[test]
    fn agents_dir_matching_distinguishes_login_home_from_isolated_home() {
        let real_home = tempfile::tempdir().expect("real home");
        let isolated = tempfile::tempdir().expect("isolated home");
        let real_agents = real_home.path().join("Library/LaunchAgents");
        let isolated_agents = isolated.path().join("Library/LaunchAgents");

        assert!(super::agents_dir_matches_home(
            &real_agents,
            real_home.path()
        ));
        assert!(!super::agents_dir_matches_home(
            &isolated_agents,
            real_home.path()
        ));
    }

    #[test]
    fn missing_gui_domain_skips_launchctl() {
        let launchctl = super::SystemLaunchctl {
            program: std::ffi::OsString::from("/usr/bin/false"),
            label: super::LABEL.to_owned(),
            overridden: false,
        };
        assert!(!launchctl.has_gui_domain(501));

        let present = super::SystemLaunchctl {
            program: std::ffi::OsString::from("/usr/bin/true"),
            label: super::LABEL.to_owned(),
            overridden: false,
        };
        assert!(present.has_gui_domain(501));
    }
}
