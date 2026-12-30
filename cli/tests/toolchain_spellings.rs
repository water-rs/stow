//! The session takes every rustc fact from the build's own resolved
//! toolchain and only checks that a request names the build's rustc.
//!
//! A refusal fails the build, so a build that succeeds under each way a
//! rustc is spelled — `RUSTC` set to a bare name, to the toolchain's
//! `<sysroot>/bin/rustc`, and an explicit `--target` — never had a
//! legitimate request refused.

mod build_fixture;
mod support;

use std::process::Command;

use build_fixture::{refused_url, stow_build_in_with_env, stow_setup_in, write_fixture};

fn rustc_output(args: &[&str]) -> String {
    let output = Command::new("rustc")
        .args(args)
        .output()
        .expect("run rustc");
    assert!(output.status.success(), "rustc {args:?} failed");
    String::from_utf8(output.stdout).expect("rustc prints UTF-8")
}

/// Build the fixture once with `args` and `env` and assert it succeeded
/// without the session refusing anything.
fn build_without_refusals(args: &[&str], env: &[(&str, &str)]) {
    let dir = support::tempdir().expect("temp dir");
    let cargo_home = support::tempdir().expect("cargo home");
    write_fixture(dir.path(), cargo_home.path(), "cfg-if = \"1\"\n");
    stow_setup_in(dir.path(), cargo_home.path());
    let cache = support::tempdir().expect("cache dir");
    let target = support::tempdir().expect("target dir");
    let output = stow_build_in_with_env(
        dir.path(),
        args,
        &refused_url(),
        &refused_url(),
        cache.path(),
        cargo_home.path(),
        target.path(),
        env,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stow build {args:?} with {env:?} failed:\n{stderr}"
    );
    assert!(
        !stderr.contains("refused the request"),
        "a legitimate request was refused:\n{stderr}"
    );
}

#[test]
fn a_bare_rustc_spelling_is_the_builds_rustc() {
    build_without_refusals(&["build", "--offline"], &[("RUSTC", "rustc")]);
}

#[test]
fn a_sysroot_spelled_rustc_is_the_builds_rustc() {
    let sysroot = rustc_output(&["--print", "sysroot"]);
    let rustc = std::path::Path::new(sysroot.trim())
        .join("bin")
        .join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
    let rustc = rustc.to_str().expect("sysroot path is UTF-8");
    build_without_refusals(&["build", "--offline"], &[("RUSTC", rustc)]);
}

#[test]
fn an_explicit_target_build_refuses_nothing() {
    let vv = rustc_output(&["-vV"]);
    let host = vv
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("rustc -vV names its host");
    build_without_refusals(&["build", "--offline", "--target", host], &[]);
}

#[cfg(unix)]
#[test]
fn conditional_flags_follow_the_session_compiler_and_wrappers() {
    use std::os::unix::fs::PermissionsExt;
    let root = support::tempdir().unwrap();
    let cargo = root.path().join(".cargo");
    std::fs::create_dir(&cargo).unwrap();
    let alias = root.path().join("global");
    std::os::unix::fs::symlink(&cargo, &alias).unwrap();
    std::fs::write(
        cargo.join("config.toml"),
        include_str!("fixtures/conditional-flags.toml"),
    )
    .unwrap();
    let vv = rustc_output(&["-vV"]);
    let host = vv.lines().find_map(|l| l.strip_prefix("host: ")).unwrap();
    let run = |cfg: &str, wrapper: &str| {
        let bin = root.path().join(cfg);
        std::fs::create_dir(&bin).unwrap();
        for name in ["rustc", "outer", "inner"] {
            let path = bin.join(name);
            std::fs::write(&path, include_bytes!("fixtures/config-probe.sh")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Command::new(env!("CARGO_BIN_EXE_stow"))
            .args(["__project-inputs", host])
            .env_clear()
            .env("PATH", bin)
            .env("CARGO_HOME", &alias)
            .env("PROBE_CFG", cfg)
            .env("RUSTC_WRAPPER", wrapper)
            .env("RUSTC_WORKSPACE_WRAPPER", "inner")
            .current_dir(root.path())
            .output()
            .unwrap()
    };
    let inputs = |output: std::process::Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let unix = inputs(run("unix", "outer"));
    assert_eq!(
        unix["flags"],
        serde_json::json!([{"cfg": "selected_by_compiler"}])
    );
    let windows = inputs(run("windows", "stow-rustc-wrapper"));
    assert_eq!(windows["flags"], serde_json::json!([]));
    let failed = run("fail", "outer");
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("resolve Cargo rustflags"));
}
