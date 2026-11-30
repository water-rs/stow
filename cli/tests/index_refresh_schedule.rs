//! `stow setup` installs a per-user periodic `stow index refresh` scheduled
//! task that resolves the active `rustc` at run time (never hardcoding the
//! setup-time version), repeated `stow setup` is idempotent (exactly one
//! task), and `stow uninstall` removes it (stow#1035).

mod support;

use std::io::Write as _;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use support::{denied_registry, hermetic_stow_env};

const DENIED_BODY: &str =
    r#"{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}"#;

/// A registry answering every OCI challenge with `DENIED` (resolving to the
/// empty index) while recording every request line so the test can prove
/// which `rustc` version `stow index refresh` queried at run time.
fn recording_denied_registry() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind recording registry");
    let url = format!("http://{}", listener.local_addr().expect("local addr"));
    let realm = url.clone();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&recorded);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let realm = realm.clone();
            let log = Arc::clone(&log);
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let read = std::io::Read::read(&mut stream, &mut buffer).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                }
                let text = String::from_utf8_lossy(&request);
                let first_line = text.lines().next().unwrap_or_default().to_owned();
                log.lock().expect("requests lock").push(first_line.clone());
                let path = first_line.split_whitespace().nth(1).unwrap_or_default();
                if path.contains("/v2") {
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"{realm}/token\",service=\"mock\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    );
                } else {
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{DENIED_BODY}",
                            DENIED_BODY.len()
                        )
                        .as_bytes(),
                    );
                }
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    (url, recorded)
}

fn stow_cmd(
    args: &[&str],
    dir: &Path,
    cargo_home: &Path,
    cache_dir: &Path,
    home: &Path,
    registry_url: &str,
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    cmd.args(args)
        .current_dir(dir)
        .env("CARGO_HOME", cargo_home);
    hermetic_stow_env(&mut cmd, registry_url, cache_dir, home);
    cmd.output().expect("run stow-cli")
}

/// Write a fake `rustc` executable into `bin_dir` that answers `--version` and
/// `-vV` with a freshly installed stable toolchain version `version` (distinct
/// from whatever version was active during `stow setup`).
fn write_fake_rustc(bin_dir: &Path, host: &str, version: &str) -> PathBuf {
    std::fs::create_dir_all(bin_dir).expect("create fake bin dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let path = bin_dir.join("rustc");
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"-vV\" ]; then\n\
               printf 'rustc {version} (000000000 2026-01-01)\\nbinary: rustc\\ncommit-hash: 000000000\\ncommit-date: 2026-01-01\\nhost: {host}\\nrelease: {version}\\nLLVM version: 20.0.0\\n'\n\
             else\n\
               printf 'rustc {version} (000000000 2026-01-01)\\n'\n\
             fi\n"
        );
        std::fs::write(&path, script).expect("write fake rustc");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake rustc");
        path
    }
    #[cfg(windows)]
    {
        let path = bin_dir.join("rustc.cmd");
        let script = format!(
            "@echo off\r\n\
             if \"%~1\"==\"-vV\" goto verbose\r\n\
             echo rustc {version} (000000000 2026-01-01)\r\n\
             exit /b 0\r\n\
             :verbose\r\n\
             echo rustc {version} (000000000 2026-01-01)\r\n\
             echo binary: rustc\r\n\
             echo commit-hash: 000000000\r\n\
             echo commit-date: 2026-01-01\r\n\
             echo host: {host}\r\n\
             echo release: {version}\r\n\
             echo LLVM version: 20.0.0\r\n"
        );
        std::fs::write(&path, script).expect("write fake rustc.cmd");
        path
    }
}

fn host_triple() -> String {
    let out = Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("rustc -vV");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("host line in rustc -vV")
        .to_owned()
}

fn assert_schedule_installed(home: &Path) {
    #[cfg(target_os = "macos")]
    {
        let agents_dir = home.join("Library").join("LaunchAgents");
        let plist = agents_dir.join(format!("{}.plist", stow_cli::index_schedule::MACOS_LABEL));
        assert!(plist.is_file(), "expected {}", plist.display());
        let refresh_plists: Vec<_> = std::fs::read_dir(&agents_dir)
            .expect("read LaunchAgents")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("index-refresh"))
            .collect();
        assert_eq!(
            refresh_plists.len(),
            1,
            "repeated setup must leave exactly 1 index-refresh plist"
        );
        let content = std::fs::read_to_string(&plist).expect("read plist");
        assert!(content.contains("<string>index</string>"));
        assert!(content.contains("<string>refresh</string>"));
        assert!(
            !content.contains("--rustc-version") && !content.contains("--target"),
            "plist must not hardcode setup-time rustc version:\n{content}"
        );
    }

    #[cfg(target_os = "linux")]
    {
        let units_dir = home.join(".config").join("systemd").join("user");
        let service = units_dir.join(stow_cli::index_schedule::SYSTEMD_SERVICE);
        let timer = units_dir.join(stow_cli::index_schedule::SYSTEMD_TIMER);
        assert!(service.is_file(), "expected {}", service.display());
        assert!(timer.is_file(), "expected {}", timer.display());
        let units: Vec<_> = std::fs::read_dir(&units_dir)
            .expect("read systemd user dir")
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("stow-index-refresh.")
            })
            .collect();
        assert_eq!(
            units.len(),
            2,
            "repeated setup must leave exactly 1 service + 1 timer"
        );
        let content = std::fs::read_to_string(&service).expect("read service");
        assert!(content.contains("index refresh"), "{content}");
        assert!(
            !content.contains("--rustc-version") && !content.contains("--target"),
            "service must not hardcode setup-time rustc version:\n{content}"
        );
    }

    #[cfg(windows)]
    {
        let run_dir = support::PrivateDaemon::run_dir_of(home);
        let task = stow_cli::index_schedule::windows_task_name(&run_dir);
        let query = Command::new("schtasks.exe")
            .args(["/Query", "/TN", &task])
            .output()
            .expect("query task");
        assert!(
            query.status.success(),
            "expected Windows scheduled task {task}:\n{}",
            String::from_utf8_lossy(&query.stderr)
        );
    }
}

fn assert_schedule_removed(home: &Path) {
    #[cfg(target_os = "macos")]
    {
        let plist = home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{}.plist", stow_cli::index_schedule::MACOS_LABEL));
        assert!(!plist.exists(), "uninstall must remove {}", plist.display());
    }
    #[cfg(target_os = "linux")]
    {
        let units_dir = home.join(".config").join("systemd").join("user");
        assert!(
            !units_dir
                .join(stow_cli::index_schedule::SYSTEMD_SERVICE)
                .exists()
        );
        assert!(
            !units_dir
                .join(stow_cli::index_schedule::SYSTEMD_TIMER)
                .exists()
        );
    }
    #[cfg(windows)]
    {
        let run_dir = support::PrivateDaemon::run_dir_of(home);
        let task = stow_cli::index_schedule::windows_task_name(&run_dir);
        let query = Command::new("schtasks.exe")
            .args(["/Query", "/TN", &task])
            .output()
            .expect("query deleted task");
        assert!(
            !query.status.success(),
            "uninstall must remove Windows scheduled task {task}"
        );
    }
}

#[test]
fn setup_installs_idempotent_refresh_task_that_tracks_runtime_rustc_and_uninstall_removes_it() {
    let dir = support::tempdir().expect("work dir");
    let home = dir.path().join("stow-home");
    let cargo_home = dir.path().join("cargo-home");
    let cache_dir = dir.path().join("cache");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(&cargo_home).expect("cargo_home");

    let registry = denied_registry();

    // 1. Repeated `stow setup` is idempotent and installs exactly one refresh task.
    for run in ["first setup", "second setup"] {
        let out = stow_cmd(
            &["setup", "--no-install-skill"],
            dir.path(),
            &cargo_home,
            &cache_dir,
            &home,
            &registry,
        );
        assert!(
            out.status.success(),
            "{run} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_schedule_installed(&home);

    // 2. Simulate installing a newer `rustc` after setup and running the
    //    scheduled command (`stow index refresh`): it must query the slice
    //    for the NEW runtime `rustc` version (`1.98.7`), not setup's version.
    let host = host_triple();
    let newer_version = "1.98.7";
    let fake_bin = dir.path().join("newer-rustc-bin");
    let fake_rustc = write_fake_rustc(&fake_bin, &host, newer_version);
    let (rec_url, requests) = recording_denied_registry();

    let mut refresh = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    refresh
        .args(["index", "refresh"])
        .current_dir(dir.path())
        .env("CARGO_HOME", &cargo_home)
        .env("RUSTC", &fake_rustc);
    hermetic_stow_env(&mut refresh, &rec_url, &cache_dir, &home);
    let refresh_out = refresh.output().expect("run stow index refresh");
    assert!(
        refresh_out.status.success(),
        "stow index refresh failed:\n{}",
        String::from_utf8_lossy(&refresh_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&refresh_out.stdout);
    assert!(
        stdout.contains(&format!("rustc-version: {newer_version}")),
        "index refresh did not resolve runtime rustc {newer_version}:\n{stdout}"
    );
    let seen = requests.lock().expect("requests lock").clone();
    assert!(
        seen.iter().any(|line| line.contains(newer_version)),
        "registry was not queried for the post-setup rustc {newer_version}: {seen:#?}"
    );

    // 3. `stow uninstall` removes the scheduled task and global cargo wiring.
    let uninstall = stow_cmd(
        &["uninstall"],
        dir.path(),
        &cargo_home,
        &cache_dir,
        &home,
        &registry,
    );
    assert!(
        uninstall.status.success(),
        "stow uninstall failed:\n{}",
        String::from_utf8_lossy(&uninstall.stderr)
    );
    assert_schedule_removed(&home);

    let cargo_cfg = std::fs::read_to_string(cargo_home.join("config.toml")).expect("cargo config");
    assert!(
        !cargo_cfg.contains("stow-rustc-wrapper"),
        "uninstall must strip stow wrapper wiring:\n{cargo_cfg}"
    );
}

#[test]
fn setup_no_schedule_skips_installing_refresh_task() {
    let dir = support::tempdir().expect("work dir");
    let home = dir.path().join("stow-home");
    let cargo_home = dir.path().join("cargo-home");
    let cache_dir = dir.path().join("cache");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(&cargo_home).expect("cargo_home");

    let out = stow_cmd(
        &["setup", "--no-install-skill", "--no-schedule"],
        dir.path(),
        &cargo_home,
        &cache_dir,
        &home,
        &denied_registry(),
    );
    assert!(
        out.status.success(),
        "stow setup --no-schedule failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    #[cfg(target_os = "macos")]
    assert!(
        !home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{}.plist", stow_cli::index_schedule::MACOS_LABEL))
            .exists()
    );
    #[cfg(target_os = "linux")]
    assert!(
        !home
            .join(".config")
            .join("systemd")
            .join("user")
            .join(stow_cli::index_schedule::SYSTEMD_TIMER)
            .exists()
    );
}
