pub fn assert_target_env() {
    for key in [
        "CMAKE_C_COMPILER_LAUNCHER",
        "CMAKE_CXX_COMPILER_LAUNCHER",
        "STOW_SESSION",
    ] {
        assert_eq!(std::env::var_os(key), None, "{key} leaked into target");
    }
    for (key, value) in std::env::vars_os() {
        let key = key.to_string_lossy();
        if key.starts_with("CC_") || key.starts_with("CXX_") || key == "RUSTC_WRAPPER" {
            let stem = std::path::Path::new(&value)
                .file_stem()
                .and_then(|s| s.to_str());
            assert!(
                !matches!(stem, Some("stow-cc" | "stow-cxx" | "stow-rustc-wrapper")),
                "{key} leaked into target: {value:?}"
            );
        }
    }
}

#[cfg(unix)]
pub fn check_socket_dir(grant: &std::path::Path) {
    use std::os::unix::{fs::PermissionsExt as _, net::UnixListener};

    let dir = std::env::temp_dir();
    assert_eq!(dir.metadata().unwrap().permissions().mode() & 0o077, 0);
    let run = dir.join("integration/workspace/stow-home/run");
    std::fs::create_dir_all(&run).unwrap();
    let _ready = UnixListener::bind(run.join("ready.sock")).unwrap();
    let _daemon = UnixListener::bind(run.join("daemon.sock")).unwrap();
    let helper = run.join("helper");
    std::fs::copy(std::env::current_exe().unwrap(), &helper).unwrap();
    let status = std::process::Command::new(helper)
        .arg("--list")
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::write(grant.with_file_name("socket-dir"), dir.to_str().unwrap()).unwrap();
}

#[test]
fn target_environment() {
    assert_target_env();
}

#[test]
fn unit_test_is_sandboxed() {
    assert!(
        std::env::var("STOW_PROBE_SECRET_TOKEN").is_err(),
        "credential env var leaked into unit test binary"
    );
}
