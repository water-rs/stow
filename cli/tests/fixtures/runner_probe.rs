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
