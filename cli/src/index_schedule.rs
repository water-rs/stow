//! Per-user periodic `stow index refresh` scheduled task (stow#1035).
//!
//! Plain `cargo` builds read the verified index slice read-only without
//! touching the network. `stow setup` installs a per-user scheduled task that
//! runs `stow index refresh` every 4 hours for whichever `rustc` is active at
//! run time (never hardcoding the setup-time version):
//!
//! - macOS: a `launchd` `LaunchAgent` (`dev.waterui.stow.index-refresh`)
//! - Linux: a `systemd` user service + timer (`stow-index-refresh.{service,timer}`)
//! - Windows: an unelevated Task Scheduler task (`stow-index-refresh-<hash>`)
//!
//! Repeated `stow setup` runs are idempotent and leave exactly one task;
//! `stow uninstall` removes it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use askama::Template;
use stow_types::error::{Context, Result};

#[cfg(target_os = "macos")]
use crate::daemon::launch_agent::{Installed as InstalledAgent, Launchctl};

/// Periodic refresh cadence in seconds (4 hours).
pub const REFRESH_INTERVAL_SECS: u64 = 4 * 60 * 60;
/// Periodic refresh cadence for systemd `OnUnitActiveSec`.
pub const REFRESH_INTERVAL_SYSTEMD: &str = "4h";
/// Periodic refresh cadence for Windows Task Scheduler ISO 8601 duration.
pub const REFRESH_INTERVAL_WINDOWS: &str = "PT4H";

/// The macOS `launchd` label for periodic index refresh.
pub const MACOS_LABEL: &str = "dev.waterui.stow.index-refresh";
/// The Linux `systemd --user` service unit file name.
pub const SYSTEMD_SERVICE: &str = "stow-index-refresh.service";
/// The Linux `systemd --user` timer unit file name.
pub const SYSTEMD_TIMER: &str = "stow-index-refresh.timer";

/// Overrides the `systemctl` executable on Linux (primarily for hermetic tests).
const STOW_SYSTEMCTL_ENV: &str = "STOW_SYSTEMCTL";
/// Overrides the `schtasks.exe` executable on Windows (primarily for hermetic tests).
const STOW_SCHTASKS_ENV: &str = "STOW_SCHTASKS";

/// First two bytes of UTF-16LE with BOM, required by `schtasks /Create /XML`.
const UTF16_LE_BOM: [u8; 2] = [0xFF, 0xFE];

/// Platform-neutral summary of a planned or installed periodic refresh task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedulePlan {
    /// macOS `launchd` per-user agent plist.
    LaunchAgent {
        /// Path to the agent plist under `~/Library/LaunchAgents`.
        plist: PathBuf,
        /// `launchd` label for the agent.
        label: String,
    },
    /// Linux `systemd --user` service and timer units.
    SystemdTimer {
        /// Path to the `.service` unit file.
        service: PathBuf,
        /// Path to the `.timer` unit file.
        timer: PathBuf,
        /// Whether `systemctl --user enable --now` activated the timer.
        activated: bool,
    },
    /// Windows per-user Task Scheduler entry.
    WindowsTask {
        /// Registered Task Scheduler task name.
        name: String,
    },
}

// ---------------------------------------------------------------------------
// macOS launchd user agent
// ---------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "index_refresh_agent.xml")]
struct IndexRefreshPlist<'a> {
    label: &'a str,
    program: &'a str,
    interval_secs: u64,
}

/// Render the macOS `launchd` plist that runs `stow index refresh` periodically.
///
/// # Errors
///
/// The executable path is not valid UTF-8 or template rendering fails.
pub fn render_macos_plist(runtime_executable: &Path) -> Result<String> {
    let program = runtime_executable.to_str().ok_or_else(|| {
        stow_types::stow_error!(
            "the stow executable path {} is not UTF-8",
            runtime_executable.display()
        )
    })?;
    IndexRefreshPlist {
        label: MACOS_LABEL,
        program,
        interval_secs: REFRESH_INTERVAL_SECS,
    }
    .render()
    .map(|mut plist| {
        plist.push('\n');
        plist
    })
    .wrap_err("render the index-refresh launch agent plist")
}

/// Install or update the macOS `launchd` periodic index-refresh agent in
/// `agents_dir`. Idempotent: leaves an unchanged, already-loaded agent alone
/// and reloads when the plist changes.
///
/// # Errors
///
/// `runtime_executable` is not absolute, writing the plist fails, or
/// `launchctl` fails.
#[cfg(target_os = "macos")]
pub fn install_macos(
    agents_dir: &Path,
    runtime_executable: &Path,
    uid: u32,
    launchctl: &impl Launchctl,
) -> Result<InstalledAgent> {
    if !runtime_executable.is_absolute() {
        return Err(stow_types::stow_error!(
            "the stow executable path {} must be absolute for launchd",
            runtime_executable.display()
        ));
    }
    let plist = agents_dir.join(format!("{MACOS_LABEL}.plist"));
    let content = render_macos_plist(runtime_executable)?;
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
        return Ok(InstalledAgent {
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
    Ok(InstalledAgent {
        plist,
        loaded: load,
    })
}

/// Remove the macOS `launchd` periodic index-refresh agent from `agents_dir`
/// and unload it if loaded. Idempotent.
///
/// # Errors
///
/// `launchctl` or file removal fails.
#[cfg(target_os = "macos")]
pub fn uninstall_macos(agents_dir: &Path, uid: u32, launchctl: &impl Launchctl) -> Result<bool> {
    let plist = agents_dir.join(format!("{MACOS_LABEL}.plist"));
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

// ---------------------------------------------------------------------------
// Linux systemd --user service + timer
// ---------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "index_refresh.service", escape = "none")]
struct SystemdServiceTemplate<'a> {
    exec_start: &'a str,
}

#[derive(Template)]
#[template(path = "index_refresh.timer", escape = "none")]
struct SystemdTimerTemplate<'a> {
    interval: &'a str,
}

/// Quote a path for systemd `ExecStart=` using double quotes and escaping
/// characters systemd interprets (`\`, `"`, `%`, `$`).
fn systemd_quote_arg(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Render the Linux `systemd --user` service unit that runs `stow index refresh`.
///
/// # Errors
///
/// `runtime_executable` is not valid UTF-8 or template rendering fails.
pub fn render_systemd_service(runtime_executable: &Path) -> Result<String> {
    let program = runtime_executable.to_str().ok_or_else(|| {
        stow_types::stow_error!(
            "the stow executable path {} is not UTF-8",
            runtime_executable.display()
        )
    })?;
    let exec_start = format!("{} index refresh", systemd_quote_arg(program));
    SystemdServiceTemplate {
        exec_start: &exec_start,
    }
    .render()
    .map(|mut unit| {
        unit.push('\n');
        unit
    })
    .wrap_err("render the systemd index-refresh service unit")
}

/// Render the Linux `systemd --user` timer unit.
///
/// # Errors
///
/// Template rendering fails.
pub fn render_systemd_timer() -> Result<String> {
    SystemdTimerTemplate {
        interval: REFRESH_INTERVAL_SYSTEMD,
    }
    .render()
    .map(|mut unit| {
        unit.push('\n');
        unit
    })
    .wrap_err("render the systemd index-refresh timer unit")
}

/// Outcome of a `systemctl --user` activation attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemctlOutcome {
    /// `systemctl --user` succeeded.
    Applied,
    /// No `systemd --user` / D-Bus session is available (e.g. containers/CI).
    Unavailable,
}

/// The `systemctl --user` operations needed by install/uninstall, abstracted
/// for unit testing.
pub trait Systemctl {
    /// Whether the active `systemd --user` instance searches `units_dir`.
    ///
    /// Returns [`SystemctlOutcome::Unavailable`] when no user D-Bus session
    /// exists or when `HOME`/`XDG_CONFIG_HOME` was redirected outside the
    /// live daemon's `UnitPath` (so isolated runs never fail with
    /// "Unit does not exist" or mutate the login user's live timer).
    ///
    /// # Errors
    ///
    /// Spawning `systemctl` fails, or it exits with an error other than an
    /// absent user session.
    fn manages_units_dir(&self, units_dir: &Path) -> Result<SystemctlOutcome>;
    /// Run `systemctl --user daemon-reload`.
    ///
    /// # Errors
    ///
    /// Spawning `systemctl` fails, or it exits with an error other than an
    /// absent user session.
    fn daemon_reload(&self) -> Result<SystemctlOutcome>;
    /// Run `systemctl --user enable --now <timer>`.
    ///
    /// # Errors
    ///
    /// Spawning `systemctl` fails, or it exits with an error other than an
    /// absent user session.
    fn enable_now(&self, timer: &str) -> Result<SystemctlOutcome>;
    /// Run `systemctl --user disable --now <timer>`.
    ///
    /// # Errors
    ///
    /// Spawning `systemctl` fails, or it exits with an error other than an
    /// absent user session.
    fn disable_now(&self, timer: &str) -> Result<SystemctlOutcome>;
}

/// Real `systemctl` (or the executable named by `STOW_SYSTEMCTL`).
#[derive(Debug)]
pub struct SystemSystemctl {
    program: OsString,
}

impl SystemSystemctl {
    /// Construct from `STOW_SYSTEMCTL`, falling back to `systemctl`.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            program: std::env::var_os(STOW_SYSTEMCTL_ENV)
                .unwrap_or_else(|| OsString::from("systemctl")),
        }
    }

    fn run_user(&self, args: &[&str]) -> Result<SystemctlOutcome> {
        let output = match Command::new(&self.program)
            .arg("--user")
            .args(args)
            .output()
        {
            Ok(output) => output,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SystemctlOutcome::Unavailable);
            }
            Err(error) => {
                return Err(error)
                    .wrap_err_with(|| format!("run {}", self.program.to_string_lossy()));
            }
        };
        if output.status.success() {
            return Ok(SystemctlOutcome::Applied);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if is_systemd_session_unavailable(&stderr) {
            tracing::debug!(
                stderr = stderr.trim(),
                "no systemd user session available; skipping systemctl activation"
            );
            return Ok(SystemctlOutcome::Unavailable);
        }
        Err(stow_types::stow_error!(
            "{} --user {} failed with {}: {}",
            self.program.to_string_lossy(),
            args.join(" "),
            output.status,
            stderr.trim()
        ))
    }
}

fn is_systemd_session_unavailable(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    [
        "failed to connect to bus",
        "system has not been booted with systemd",
        "cannot find dbus",
        "no medium found",
        "transport endpoint is not connected",
        "failed to connect to user scope bus",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn parse_systemd_unit_paths(stdout: &str) -> Vec<PathBuf> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut paths = Vec::new();
    let mut start = 0;
    for (boundary, _) in trimmed.match_indices(" /") {
        let entry = trimmed[start..boundary].trim();
        if !entry.is_empty() {
            paths.push(PathBuf::from(entry));
        }
        start = boundary + 1;
    }
    let tail = trimmed[start..].trim();
    if !tail.is_empty() {
        paths.push(PathBuf::from(tail));
    }
    paths
}

fn paths_match(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(left), Ok(right)) if left == right
        )
}

impl Systemctl for SystemSystemctl {
    fn manages_units_dir(&self, units_dir: &Path) -> Result<SystemctlOutcome> {
        let output = match Command::new(&self.program)
            .args(["--user", "show", "--property=UnitPath", "--value"])
            .output()
        {
            Ok(output) => output,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SystemctlOutcome::Unavailable);
            }
            Err(error) => {
                return Err(error)
                    .wrap_err_with(|| format!("run {}", self.program.to_string_lossy()));
            }
        };
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if is_systemd_session_unavailable(&stderr) {
                tracing::debug!(
                    stderr = stderr.trim(),
                    "no systemd user session available; skipping systemctl activation"
                );
                return Ok(SystemctlOutcome::Unavailable);
            }
            return Err(stow_types::stow_error!(
                "{} --user show --property=UnitPath --value failed with {}: {}",
                self.program.to_string_lossy(),
                output.status,
                stderr.trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let search_paths = parse_systemd_unit_paths(&stdout);
        // A no-op stub (e.g. `STOW_SYSTEMCTL=/usr/bin/true` in tests) exits 0
        // with empty stdout; a real `systemd --user` always reports UnitPath.
        if search_paths.is_empty()
            || search_paths
                .iter()
                .any(|candidate| paths_match(candidate, units_dir))
        {
            return Ok(SystemctlOutcome::Applied);
        }
        tracing::debug!(
            units_dir = %units_dir.display(),
            "systemd --user UnitPath does not include target units directory; skipping systemctl activation"
        );
        Ok(SystemctlOutcome::Unavailable)
    }

    fn daemon_reload(&self) -> Result<SystemctlOutcome> {
        self.run_user(&["daemon-reload"])
    }

    fn enable_now(&self, timer: &str) -> Result<SystemctlOutcome> {
        self.run_user(&["enable", "--now", timer])
    }

    fn disable_now(&self, timer: &str) -> Result<SystemctlOutcome> {
        let output = match Command::new(&self.program)
            .args(["--user", "disable", "--now", timer])
            .output()
        {
            Ok(output) => output,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SystemctlOutcome::Unavailable);
            }
            Err(error) => {
                return Err(error)
                    .wrap_err_with(|| format!("run {}", self.program.to_string_lossy()));
            }
        };
        if output.status.success() {
            return Ok(SystemctlOutcome::Applied);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if is_systemd_session_unavailable(&stderr)
            || stderr.to_ascii_lowercase().contains("does not exist")
            || stderr.to_ascii_lowercase().contains("not loaded")
        {
            return Ok(SystemctlOutcome::Unavailable);
        }
        Err(stow_types::stow_error!(
            "{} --user disable --now {timer} failed with {}: {}",
            self.program.to_string_lossy(),
            output.status,
            stderr.trim()
        ))
    }
}

/// Outcome of [`install_systemd`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledSystemd {
    /// Path to the written `.service` unit file.
    pub service: PathBuf,
    /// Path to the written `.timer` unit file.
    pub timer: PathBuf,
    /// Whether `systemctl --user` activated the timer.
    pub activated: bool,
}

/// Install or update the Linux `systemd --user` service and timer units.
///
/// Idempotent: writes under `units_dir`, leaves unchanged files intact, and
/// gracefully skips `systemctl --user` activation when no user D-Bus session
/// exists.
///
/// # Errors
///
/// `runtime_executable` is not absolute, writing unit files fails, or
/// `systemctl` fails with an error other than an absent user session.
pub fn install_systemd(
    units_dir: &Path,
    runtime_executable: &Path,
    systemctl: &impl Systemctl,
) -> Result<InstalledSystemd> {
    if !runtime_executable.is_absolute() {
        return Err(stow_types::stow_error!(
            "the stow executable path {} must be absolute for systemd",
            runtime_executable.display()
        ));
    }
    let service = units_dir.join(SYSTEMD_SERVICE);
    let timer = units_dir.join(SYSTEMD_TIMER);
    let service_content = render_systemd_service(runtime_executable)?;
    let timer_content = render_systemd_timer()?;

    std::fs::create_dir_all(units_dir)
        .wrap_err_with(|| format!("create {}", units_dir.display()))?;
    write_if_changed(&service, &service_content)?;
    write_if_changed(&timer, &timer_content)?;

    let activated = match systemctl.manages_units_dir(units_dir)? {
        SystemctlOutcome::Applied => match systemctl.daemon_reload()? {
            SystemctlOutcome::Applied => {
                systemctl.enable_now(SYSTEMD_TIMER)? == SystemctlOutcome::Applied
            }
            SystemctlOutcome::Unavailable => false,
        },
        SystemctlOutcome::Unavailable => false,
    };
    Ok(InstalledSystemd {
        service,
        timer,
        activated,
    })
}

/// Disable and remove the Linux `systemd --user` service and timer units from
/// `units_dir`. Idempotent.
///
/// # Errors
///
/// Removing an existing file fails or `systemctl` fails unexpectedly.
pub fn uninstall_systemd(units_dir: &Path, systemctl: &impl Systemctl) -> Result<bool> {
    let service = units_dir.join(SYSTEMD_SERVICE);
    let timer = units_dir.join(SYSTEMD_TIMER);
    let mut removed = false;
    let managed = (timer.exists() || service.exists())
        && systemctl.manages_units_dir(units_dir)? == SystemctlOutcome::Applied;
    if managed {
        let _ = systemctl.disable_now(SYSTEMD_TIMER)?;
    }
    for path in [&timer, &service] {
        match std::fs::remove_file(path) {
            Ok(()) => removed = true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).wrap_err_with(|| format!("remove {}", path.display()));
            }
        }
    }
    if removed && managed {
        let _ = systemctl.daemon_reload()?;
    }
    Ok(removed)
}

fn write_if_changed(path: &Path, content: &str) -> Result<bool> {
    let changed = match std::fs::read_to_string(path) {
        Ok(existing) => existing != content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => return Err(error).wrap_err_with(|| format!("read {}", path.display())),
    };
    if changed {
        std::fs::write(path, content).wrap_err_with(|| format!("write {}", path.display()))?;
    }
    Ok(changed)
}

// ---------------------------------------------------------------------------
// Windows Task Scheduler task
// ---------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "index_refresh_task.xml")]
struct WindowsTaskTemplate<'a> {
    user_sid: &'a str,
    program: &'a str,
    interval: &'a str,
}

/// Deterministic Windows Task Scheduler task name scoped to `run_dir` so
/// isolated test homes never collide with the user's real task (mirroring
/// [`crate::daemon::scheduled_task::task_name`]).
#[must_use]
pub fn windows_task_name(run_dir: &Path) -> String {
    let digest = blake3::hash(run_dir.as_os_str().as_encoded_bytes()).to_hex();
    format!("stow-index-refresh-{}", &digest[..32])
}

/// Render the Windows Task Scheduler 1.2 XML definition for periodic
/// `stow index refresh`.
///
/// # Errors
///
/// `runtime_executable` is not valid UTF-8 or template rendering fails.
pub fn render_windows_task_xml(user_sid: &str, runtime_executable: &Path) -> Result<String> {
    let program = runtime_executable.to_str().ok_or_else(|| {
        stow_types::stow_error!(
            "the stow executable path {} is not UTF-8",
            runtime_executable.display()
        )
    })?;
    WindowsTaskTemplate {
        user_sid,
        program,
        interval: REFRESH_INTERVAL_WINDOWS,
    }
    .render()
    .map(|mut xml| {
        xml.push('\n');
        xml
    })
    .wrap_err("render the index-refresh scheduled task XML")
}

fn utf16_le_file(text: &str) -> Vec<u8> {
    let mut bytes = UTF16_LE_BOM.to_vec();
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes
}

/// The `schtasks.exe` operations needed to install/remove the periodic
/// index-refresh task, abstracted for cross-platform unit tests.
pub trait Schtasks {
    /// Register or replace the scheduled task from an XML definition file.
    ///
    /// # Errors
    ///
    /// Spawning `schtasks` fails or it exits non-zero.
    fn create_from_xml(&self, name: &str, xml_path: &Path) -> Result<()>;
    /// Delete a registered scheduled task by name.
    ///
    /// # Errors
    ///
    /// Spawning `schtasks` fails or it exits non-zero.
    fn delete(&self, name: &str) -> Result<()>;
    /// Check whether a scheduled task with `name` is currently registered.
    ///
    /// # Errors
    ///
    /// Spawning `schtasks` fails.
    fn is_registered(&self, name: &str) -> Result<bool>;
}

/// Real `schtasks.exe` (or the executable named by `STOW_SCHTASKS`).
#[derive(Debug)]
pub struct SystemSchtasks {
    program: OsString,
}

impl SystemSchtasks {
    /// Construct from `STOW_SCHTASKS`, falling back to `schtasks.exe`.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            program: std::env::var_os(STOW_SCHTASKS_ENV)
                .unwrap_or_else(|| OsString::from("schtasks.exe")),
        }
    }

    fn run(&self, args: &[OsString]) -> Result<Output> {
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
}

impl Schtasks for SystemSchtasks {
    fn create_from_xml(&self, name: &str, xml_path: &Path) -> Result<()> {
        self.checked(&[
            OsString::from("/Create"),
            OsString::from("/XML"),
            xml_path.as_os_str().to_owned(),
            OsString::from("/TN"),
            OsString::from(name),
            OsString::from("/F"),
        ])
    }

    fn delete(&self, name: &str) -> Result<()> {
        self.checked(&[
            OsString::from("/Delete"),
            OsString::from("/TN"),
            OsString::from(name),
            OsString::from("/F"),
        ])
    }

    fn is_registered(&self, name: &str) -> Result<bool> {
        Ok(self
            .run(&[
                OsString::from("/Query"),
                OsString::from("/TN"),
                OsString::from(name),
            ])?
            .status
            .success())
    }
}

/// Register (or replace in place) the Windows Task Scheduler periodic
/// index-refresh task for `run_dir`. Idempotent via `/F`.
///
/// # Errors
///
/// Either path is relative, XML rendering/writing fails, or `schtasks` fails.
pub fn install_windows_with(
    run_dir: &Path,
    runtime_executable: &Path,
    user_sid: &str,
    schtasks: &impl Schtasks,
) -> Result<String> {
    for path in [run_dir, runtime_executable] {
        if !path.is_absolute() {
            return Err(stow_types::stow_error!(
                "the path {} must be absolute for the scheduled task",
                path.display()
            ));
        }
    }
    let name = windows_task_name(run_dir);
    let xml = render_windows_task_xml(user_sid, runtime_executable)?;
    std::fs::create_dir_all(run_dir).wrap_err_with(|| format!("create {}", run_dir.display()))?;
    let file = run_dir.join("index-refresh-task.xml");
    std::fs::write(&file, utf16_le_file(&xml))
        .wrap_err_with(|| format!("write {}", file.display()))?;
    let created = schtasks.create_from_xml(&name, &file);
    let _ = std::fs::remove_file(&file);
    created.wrap_err_with(|| format!("register the index-refresh scheduled task {name}"))?;
    Ok(name)
}

/// Unregister the Windows Task Scheduler periodic index-refresh task for
/// `run_dir` if present. Idempotent.
///
/// # Errors
///
/// `schtasks` fails while deleting an existing task.
pub fn uninstall_windows_with(run_dir: &Path, schtasks: &impl Schtasks) -> Result<bool> {
    let name = windows_task_name(run_dir);
    if !schtasks.is_registered(&name)? {
        return Ok(false);
    }
    schtasks.delete(&name)?;
    Ok(true)
}

/// Remove the Windows periodic index-refresh task for `run_dir` using the
/// system `schtasks.exe` (used by test fixture cleanup and `stow uninstall`).
///
/// # Errors
///
/// `schtasks.exe` fails while removing a registered task.
#[cfg(windows)]
pub fn unregister_windows_task(run_dir: &Path) -> Result<bool> {
    uninstall_windows_with(run_dir, &SystemSchtasks::from_env())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::*;

    #[cfg(target_os = "macos")]
    #[derive(Default)]
    struct MockLaunchctl {
        unmanaged: bool,
        loaded: RefCell<bool>,
        calls: RefCell<Vec<String>>,
    }

    #[cfg(target_os = "macos")]
    impl Launchctl for MockLaunchctl {
        fn manages_agents_dir(&self, _agents_dir: &Path, _uid: u32) -> bool {
            !self.unmanaged
        }

        fn is_loaded(&self, uid: u32) -> Result<bool> {
            self.calls.borrow_mut().push(format!("print {uid}"));
            Ok(*self.loaded.borrow())
        }

        fn bootstrap(&self, uid: u32, plist: &Path) -> Result<()> {
            self.calls
                .borrow_mut()
                .push(format!("bootstrap {uid} {}", plist.display()));
            *self.loaded.borrow_mut() = true;
            Ok(())
        }

        fn bootout(&self, uid: u32) -> Result<()> {
            self.calls.borrow_mut().push(format!("bootout {uid}"));
            *self.loaded.borrow_mut() = false;
            Ok(())
        }
    }

    #[test]
    fn macos_plist_runs_index_refresh_without_hardcoding_rustc_version() {
        let plist = render_macos_plist(Path::new("/opt/stow/bin/stow-cli")).expect("render plist");
        assert!(plist.contains("<string>dev.waterui.stow.index-refresh</string>"));
        assert!(plist.contains("<string>/opt/stow/bin/stow-cli</string>"));
        assert!(plist.contains("<string>index</string>"));
        assert!(plist.contains("<string>refresh</string>"));
        assert!(plist.contains("<integer>14400</integer>"));
        assert!(
            !plist.contains("--rustc-version") && !plist.contains("--target"),
            "scheduled refresh must probe the active rustc at runtime:\n{plist}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_install_is_idempotent_and_uninstall_removes_plist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agents = dir.path().join("LaunchAgents");
        let exe = Path::new("/opt/stow/bin/stow-cli");
        let ctl = MockLaunchctl::default();

        let first = install_macos(&agents, exe, 501, &ctl).expect("first install");
        assert!(first.loaded);
        assert!(first.plist.is_file());

        let second = install_macos(&agents, exe, 501, &ctl).expect("second install");
        assert!(
            !second.loaded,
            "repeated install must leave the agent alone"
        );
        let plists: Vec<_> = std::fs::read_dir(&agents)
            .expect("read agents")
            .flatten()
            .collect();
        assert_eq!(plists.len(), 1, "repeated setup must leave exactly 1 plist");

        assert!(uninstall_macos(&agents, 501, &ctl).expect("uninstall"));
        assert!(!first.plist.exists());
        assert!(
            !uninstall_macos(&agents, 501, &ctl).expect("second uninstall"),
            "repeated uninstall must be a clean no-op"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_isolated_home_writes_and_removes_plist_without_calling_launchctl() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agents = dir.path().join("LaunchAgents");
        let exe = Path::new("/opt/stow/bin/stow-cli");
        let ctl = MockLaunchctl {
            unmanaged: true,
            loaded: RefCell::new(true),
            ..MockLaunchctl::default()
        };

        let installed = install_macos(&agents, exe, 501, &ctl).expect("install");
        assert!(!installed.loaded);
        assert!(installed.plist.is_file());
        assert!(ctl.calls.borrow().is_empty());

        assert!(uninstall_macos(&agents, 501, &ctl).expect("uninstall"));
        assert!(!installed.plist.exists());
        assert!(ctl.calls.borrow().is_empty());
    }

    #[derive(Default)]
    struct MockSystemctl {
        unavailable: bool,
        outside_unit_path: bool,
        calls: RefCell<Vec<String>>,
    }

    impl Systemctl for MockSystemctl {
        fn manages_units_dir(&self, units_dir: &Path) -> Result<SystemctlOutcome> {
            self.calls
                .borrow_mut()
                .push(format!("manages {}", units_dir.display()));
            Ok(if self.unavailable || self.outside_unit_path {
                SystemctlOutcome::Unavailable
            } else {
                SystemctlOutcome::Applied
            })
        }

        fn daemon_reload(&self) -> Result<SystemctlOutcome> {
            self.calls.borrow_mut().push("daemon-reload".to_owned());
            Ok(if self.unavailable {
                SystemctlOutcome::Unavailable
            } else {
                SystemctlOutcome::Applied
            })
        }

        fn enable_now(&self, timer: &str) -> Result<SystemctlOutcome> {
            self.calls.borrow_mut().push(format!("enable {timer}"));
            Ok(if self.unavailable {
                SystemctlOutcome::Unavailable
            } else {
                SystemctlOutcome::Applied
            })
        }

        fn disable_now(&self, timer: &str) -> Result<SystemctlOutcome> {
            self.calls.borrow_mut().push(format!("disable {timer}"));
            Ok(if self.unavailable {
                SystemctlOutcome::Unavailable
            } else {
                SystemctlOutcome::Applied
            })
        }
    }

    #[test]
    fn systemd_units_render_install_idempotently_and_uninstall() {
        let dir = tempfile::tempdir().expect("tempdir");
        let units = dir.path().join("systemd/user");
        let exe = dir.path().join("stow cli");
        let ctl = MockSystemctl::default();

        let first = install_systemd(&units, &exe, &ctl).expect("first install");
        assert!(first.activated);
        let service_text = std::fs::read_to_string(&first.service).expect("service");
        let timer_text = std::fs::read_to_string(&first.timer).expect("timer");
        let expected_exec = format!(
            "ExecStart={} index refresh",
            systemd_quote_arg(&exe.to_string_lossy())
        );
        assert!(service_text.contains(&expected_exec), "{service_text}");
        assert!(
            !service_text.contains("--rustc-version") && !service_text.contains("--target"),
            "{service_text}"
        );
        assert!(timer_text.contains("OnUnitActiveSec=4h"), "{timer_text}");

        // Second install is idempotent and leaves exactly one service + timer pair.
        let second = install_systemd(&units, &exe, &ctl).expect("second install");
        assert_eq!(second, first);
        let files: BTreeSet<String> = std::fs::read_dir(&units)
            .expect("read units")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            files,
            BTreeSet::from([SYSTEMD_SERVICE.to_owned(), SYSTEMD_TIMER.to_owned()])
        );

        assert!(uninstall_systemd(&units, &ctl).expect("uninstall"));
        assert!(!first.service.exists() && !first.timer.exists());
        assert!(!uninstall_systemd(&units, &ctl).expect("second uninstall"));
    }

    #[test]
    fn systemd_install_writes_units_cleanly_when_no_user_bus_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let units = dir.path().join("systemd/user");
        let exe = dir.path().join("stow-cli");
        let ctl = MockSystemctl {
            unavailable: true,
            ..MockSystemctl::default()
        };

        let installed = install_systemd(&units, &exe, &ctl).expect("install without bus");
        assert!(!installed.activated);
        assert!(installed.service.is_file());
        assert!(installed.timer.is_file());
    }

    #[test]
    fn systemd_install_and_uninstall_skip_systemctl_when_units_dir_outside_unit_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let units = dir.path().join("isolated/systemd/user");
        let exe = dir.path().join("stow-cli");
        let ctl = MockSystemctl {
            outside_unit_path: true,
            ..MockSystemctl::default()
        };

        let installed = install_systemd(&units, &exe, &ctl).expect("install outside UnitPath");
        assert!(!installed.activated);
        assert!(installed.service.is_file());
        assert!(installed.timer.is_file());
        assert_eq!(
            *ctl.calls.borrow(),
            vec![format!("manages {}", units.display())],
            "must not call daemon-reload or enable when units_dir is outside UnitPath"
        );

        assert!(uninstall_systemd(&units, &ctl).expect("uninstall outside UnitPath"));
        assert!(!installed.service.exists() && !installed.timer.exists());
        assert_eq!(
            *ctl.calls.borrow(),
            vec![
                format!("manages {}", units.display()),
                format!("manages {}", units.display()),
            ],
            "must not disable the login user's live timer when uninstalling an isolated dir"
        );
    }

    #[test]
    fn parse_systemd_unit_paths_handles_standard_and_spaced_entries() {
        let raw = "/home/runner/.config/systemd/user /home/alice smith/.config/systemd/user /etc/systemd/user\n";
        assert_eq!(
            parse_systemd_unit_paths(raw),
            vec![
                PathBuf::from("/home/runner/.config/systemd/user"),
                PathBuf::from("/home/alice smith/.config/systemd/user"),
                PathBuf::from("/etc/systemd/user"),
            ]
        );
        assert_eq!(
            parse_systemd_unit_paths("   \n"),
            [] as [std::path::PathBuf; 0]
        );
    }

    #[derive(Default)]
    struct MockSchtasks {
        registered: RefCell<BTreeSet<String>>,
        last_xml: RefCell<Option<String>>,
    }

    impl Schtasks for MockSchtasks {
        fn create_from_xml(&self, name: &str, xml_path: &Path) -> Result<()> {
            let raw = std::fs::read(xml_path).expect("read utf16 xml");
            assert_eq!(&raw[..2], &UTF16_LE_BOM, "XML must carry UTF-16LE BOM");
            let units: Vec<u16> = raw[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();
            *self.last_xml.borrow_mut() = Some(String::from_utf16(&units).expect("valid utf16"));
            self.registered.borrow_mut().insert(name.to_owned());
            Ok(())
        }

        fn delete(&self, name: &str) -> Result<()> {
            self.registered.borrow_mut().remove(name);
            Ok(())
        }

        fn is_registered(&self, name: &str) -> Result<bool> {
            Ok(self.registered.borrow().contains(name))
        }
    }

    #[test]
    fn windows_task_install_is_idempotent_and_uninstall_removes_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let run_dir = dir.path().join("run");
        let exe = dir.path().join("stow-cli.exe");
        let schtasks = MockSchtasks::default();

        let first = install_windows_with(&run_dir, &exe, "S-1-5-21-1-2-3-1001", &schtasks)
            .expect("first register");
        let second = install_windows_with(&run_dir, &exe, "S-1-5-21-1-2-3-1001", &schtasks)
            .expect("second register");
        assert_eq!(first, second);
        assert_eq!(
            schtasks.registered.borrow().len(),
            1,
            "repeated setup must leave exactly 1 Windows scheduled task"
        );
        let xml = schtasks
            .last_xml
            .borrow()
            .clone()
            .expect("captured task xml");
        assert!(xml.contains("<Interval>PT4H</Interval>"), "{xml}");
        assert!(
            xml.contains("<Arguments>index refresh</Arguments>"),
            "{xml}"
        );
        assert!(
            !xml.contains("--rustc-version") && !xml.contains("--target"),
            "{xml}"
        );
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"), "{xml}");
        assert!(
            !run_dir.join("index-refresh-task.xml").exists(),
            "temporary XML file must be removed after registration"
        );

        assert!(uninstall_windows_with(&run_dir, &schtasks).expect("uninstall"));
        assert!(schtasks.registered.borrow().is_empty());
        assert!(!uninstall_windows_with(&run_dir, &schtasks).expect("second uninstall"));
    }
}
