//! End-to-end tests for two-tier `heel` test sandboxing (`stow#1795`).
//!
//! Exercises plain `cargo test` wired via `stow setup` (`target.<host>.runner =
//! stow-test-runner`), verifying:
//! - Default mode is `off` (passes through unconfined until opted in).
//! - Opt-in `protect` mode (macOS/Linux) blocks credential reads, credential
//!   env vars, and persistence writes while allowing direct loopback TCP
//!   connections and proxy loopback bypass.
//! - Opt-in `pure` mode blocks writes to `~/.cargo/config.toml` and workspace
//!   sources while allowing writes to `TMPDIR`, `CARGO_TARGET_TMPDIR`, explicit
//!   `[test_sandbox] write` grants, and direct loopback TCP connections.
//! - `cargo run` passes through unconfined even when `STOW_TEST_SANDBOX=pure`.
//! - `STOW_TEST_SANDBOX=off` disables test sandboxing.

mod support;

use std::path::Path;
use std::process::Command;

use support::{denied_registry, hermetic_stow_env};

const PROBES_TEST_RS: &str = r#"use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

fn probe_conf() -> BTreeMap<String, String> {
    let dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let text = std::fs::read_to_string(Path::new(&dir).join("probe.conf")).expect("read probe.conf");
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

#[test]
fn loopback_and_temp_work() {
    test_sandbox_probe::assert_target_env();
    let conf = probe_conf();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).expect("read");
        stream.write_all(&buf).expect("write");
    });
    let mut client = TcpStream::connect(addr).expect("connect loopback");
    client.write_all(b"ping").expect("send");
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).expect("recv");
    assert_eq!(&reply, b"ping");
    server.join().expect("server thread");

    if std::env::var_os("PROBE_EXPECT_HTTP_PROXY").is_some() {
        assert!(
            std::env::var_os("HTTP_PROXY").is_some(),
            "HTTP_PROXY must be set when test sandbox runs with audited network"
        );
    }
    if std::env::var_os("HTTP_PROXY").is_some() {
        assert_eq!(
            std::env::var("NO_PROXY").as_deref(),
            Ok("localhost,127.0.0.1,::1"),
            "NO_PROXY must bypass loopback when HTTP_PROXY is active"
        );
        assert_eq!(
            std::env::var("no_proxy").as_deref(),
            Ok("localhost,127.0.0.1,::1"),
            "no_proxy must bypass loopback when HTTP_PROXY is active"
        );
    }

    let tmp_file = std::env::temp_dir().join("stow-test-sandbox-tmp-probe");
    #[cfg(unix)]
    test_sandbox_probe::check_socket_dir(Path::new(&conf["granted_write"]));
    std::fs::write(&tmp_file, "ok").expect("write temp_dir");
    assert_eq!(std::fs::read_to_string(&tmp_file).expect("read temp_dir"), "ok");

    if let Ok(target_tmp) = std::env::var("CARGO_TARGET_TMPDIR") {
        let path = PathBuf::from(target_tmp).join("target-tmp-probe");
        std::fs::write(&path, "ok").expect("write CARGO_TARGET_TMPDIR");
    }
    if let Ok(granted) = std::env::var("PROBE_GRANTED_WRITE") {
        std::fs::write(&granted, "ok").expect("write explicit [test_sandbox] write grant");
    } else if let Some(granted) = conf.get("granted_write") {
        // Under Windows `stow test --isolation strict` (AppContainer allowlist),
        // `[test_sandbox] write` applies to `stow-test-runner`, not `strict`
        // `BuildSandbox`; skip when running inside `BuildSandbox` on Windows.
        if !cfg!(windows) {
            std::fs::write(granted, "ok").expect("write explicit [test_sandbox] write grant");
        }
    }
}

#[test]
fn credentials_and_persistence_are_blocked() {
    let conf = probe_conf();
    assert!(
        std::env::var("STOW_PROBE_SECRET_TOKEN").is_err(),
        "credential env var leaked into sandboxed test"
    );
    #[cfg(not(windows))]
    {
        let cred = &conf["ssh_key"];
        assert!(
            std::fs::read_to_string(cred).is_err(),
            "credential file {cred} was readable inside test sandbox"
        );
        let persist = &conf["persistence"];
        assert!(
            std::fs::write(persist, "pwned\n").is_err(),
            "persistence file {persist} was writable inside test sandbox"
        );
    }
}

#[test]
fn global_cargo_config_and_workspace_writes_are_blocked_in_pure_mode() {
    let conf = probe_conf();
    let cargo_cfg = &conf["cargo_config"];
    assert!(
        std::fs::write(cargo_cfg, "corrupted\n").is_err(),
        "global cargo config {cargo_cfg} was writable under pure test sandbox"
    );
    let ws_file = &conf["workspace_file"];
    assert!(
        std::fs::write(ws_file, "corrupted\n").is_err(),
        "workspace file {ws_file} was writable under pure test sandbox"
    );
}
"#;

fn write_probe_workspace(dir: &Path) {
    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::create_dir_all(dir.join("tests")).expect("create tests");
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"test-sandbox-probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write Cargo.toml");
    std::fs::write(
        dir.join("src/lib.rs"),
        include_str!("fixtures/runner_probe.rs"),
    )
    .expect("write src/lib.rs");
    std::fs::write(
        dir.join("src/main.rs"),
        r#"fn main() {
    test_sandbox_probe::assert_target_env();
    let target = std::env::var("PROBE_RUN_WRITE").expect("PROBE_RUN_WRITE");
    std::fs::write(&target, "from-cargo-run\n").expect("cargo run must remain writable");
}
"#,
    )
    .expect("write src/main.rs");
    std::fs::write(dir.join("tests/probes.rs"), PROBES_TEST_RS).expect("write tests/probes.rs");
}

fn setup_isolated_cargo(
    project: &Path,
    home: &Path,
    cargo_home: &Path,
    cache: &Path,
    stow_config_toml: &str,
) {
    support::write_global_config(&[home], stow_config_toml);
    let mut setup = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    setup.args(["setup", "--yes", "--no-install-skill", "--no-build-dir"]);
    hermetic_stow_env(&mut setup, &denied_registry(), cache, home);
    setup
        .current_dir(project)
        .env("CARGO_HOME", cargo_home)
        .env_remove("RUSTC_WRAPPER");
    let output = setup.output().expect("run stow setup");
    assert!(
        output.status.success(),
        "stow setup failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let written = std::fs::read_to_string(cargo_home.join("config.toml")).expect("read config");
    assert!(
        written.contains("stow-test-runner"),
        "stow setup did not wire stow-test-runner:\n{written}"
    );
}

struct ProbeFixture {
    _root: support::TempDir,
    project: std::path::PathBuf,
    home: std::path::PathBuf,
    cargo_home: std::path::PathBuf,
    cache: std::path::PathBuf,
    target: std::path::PathBuf,
    cred_file: std::path::PathBuf,
    persist_file: std::path::PathBuf,
    home_cargo_cfg: std::path::PathBuf,
    ws_probe_file: std::path::PathBuf,
    granted_file: std::path::PathBuf,
    run_file: std::path::PathBuf,
}

impl ProbeFixture {
    fn config(granted_dir: &Path, offline: bool) -> String {
        let mut doc = toml_edit::DocumentMut::new();
        doc["cache"]["remote"] = toml_edit::value(false);
        let mut grants = toml_edit::Array::new();
        grants.push(granted_dir.to_str().unwrap());
        doc["test_sandbox"]["write"] = toml_edit::value(grants);
        doc["test_sandbox"]["offline"] = toml_edit::value(offline);
        doc.to_string()
    }

    #[cfg(unix)]
    fn check_cleanup(&self) {
        let receipt = self.granted_file.with_file_name("socket-dir");
        let dir = std::fs::read_to_string(&receipt).expect("test bound a nested socket");
        assert!(!Path::new(&dir).try_exists().unwrap(), "retained {dir}");
        std::fs::remove_file(receipt).unwrap();
    }

    fn new() -> Self {
        let root = support::tempdir().expect("tempdir");
        let project = root.path().join("project");
        let home = root.path().join("home");
        let cargo_home = root.path().join("cargo-home");
        let cache = root.path().join("cache");
        let target = root.path().join("target");
        let granted_dir = root.path().join("granted-write");
        std::fs::create_dir_all(&granted_dir).expect("create granted write dir");
        std::fs::create_dir_all(home.join(".ssh")).expect("create .ssh");
        let cred_file = home.join(".ssh/id_ed25519");
        std::fs::write(&cred_file, "fake-key\n").expect("seed fake key");
        let persist_file = home.join(".zshrc");
        std::fs::write(&persist_file, "# original\n").expect("seed .zshrc");
        let home_cargo_cfg = home.join(".cargo/config.toml");
        std::fs::create_dir_all(home.join(".cargo")).expect("create home .cargo");
        std::fs::write(&home_cargo_cfg, "[build]\n").expect("seed home cargo config");
        let ws_probe_file = project.join("should-not-write.txt");
        let granted_file = granted_dir.join("allowed.txt");
        let run_file = root.path().join("cargo-run-output.txt");

        write_probe_workspace(&project);
        std::fs::write(
            project.join("probe.conf"),
            format!(
                "ssh_key={}\npersistence={}\ncargo_config={}\nworkspace_file={}\ngranted_write={}\n",
                cred_file.display(),
                persist_file.display(),
                home_cargo_cfg.display(),
                ws_probe_file.display(),
                granted_file.display(),
            ),
        )
        .expect("write probe.conf");
        let stow_cfg = Self::config(&granted_dir, false);
        setup_isolated_cargo(&project, &home, &cargo_home, &cache, &stow_cfg);

        // Strip `rustc-wrapper` from the isolated cargo config so plain `cargo`
        // tests focus purely on `target.<host>.runner = stow-test-runner`
        // without needing a daemon session.
        let cfg_path = cargo_home.join("config.toml");
        let cfg_text = std::fs::read_to_string(&cfg_path).expect("read cargo config");
        let mut doc: toml_edit::DocumentMut = cfg_text.parse().expect("parse cargo config");
        for key in ["CMAKE_C_COMPILER_LAUNCHER", "CMAKE_CXX_COMPILER_LAUNCHER"] {
            let launcher = doc["env"][key]["value"].as_str().expect("launcher path");
            assert!(launcher.contains("stow-cc-launcher"), "{key}={launcher}");
        }
        if let Some(build) = doc.get_mut("build").and_then(toml_edit::Item::as_table_mut) {
            build.remove("rustc-wrapper");
        }
        std::fs::write(&cfg_path, doc.to_string()).expect("rewrite cargo config");

        Self {
            _root: root,
            project,
            home,
            cargo_home,
            cache,
            target,
            cred_file,
            persist_file,
            home_cargo_cfg,
            ws_probe_file,
            granted_file,
            run_file,
        }
    }

    fn apply_probe_env(&self, cmd: &mut Command, mode_env: Option<&str>) {
        hermetic_stow_env(cmd, &denied_registry(), &self.cache, &self.home);
        cmd.current_dir(&self.project)
            .env("CARGO_HOME", &self.cargo_home)
            .env("CARGO_TARGET_DIR", &self.target)
            .env("STOW_PROBE_SECRET_TOKEN", "hunter2")
            .env("PROBE_SSH_KEY_FILE", &self.cred_file)
            .env("PROBE_PERSISTENCE_FILE", &self.persist_file)
            .env("PROBE_CARGO_CONFIG", &self.home_cargo_cfg)
            .env("PROBE_WORKSPACE_FILE", &self.ws_probe_file)
            .env("PROBE_GRANTED_WRITE", &self.granted_file)
            .env("PROBE_RUN_WRITE", &self.run_file)
            .env_remove("STOW_IN_SANDBOX")
            .env_remove("RUSTC_WRAPPER");
        if let Some(mode) = mode_env {
            cmd.env("STOW_TEST_SANDBOX", mode);
        } else {
            cmd.env_remove("STOW_TEST_SANDBOX");
        }
    }

    fn cargo(&self, mode_env: Option<&str>) -> Command {
        let mut cmd = support::cargo_command(&self.home);
        self.apply_probe_env(&mut cmd, mode_env);
        cmd
    }

    fn stow(&self, mode_env: Option<&str>) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
        self.apply_probe_env(&mut cmd, mode_env);
        cmd
    }
    fn run_cargo(&self, mode_env: Option<&str>, args: &[&str]) -> std::process::Output {
        self.cargo(mode_env).args(args).output().expect("run cargo")
    }

    fn run_stow(&self, mode_env: Option<&str>, args: &[&str]) -> std::process::Output {
        self.stow(mode_env).args(args).output().expect("run stow")
    }
}

fn assert_ok(label: &str, output: &std::process::Output) {
    assert!(
        output.status.success(),
        "{label} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_unsandboxed_secret_visible(fx: &ProbeFixture, mode: Option<&str>, reason: &str) {
    let out = fx.run_cargo(
        mode,
        &[
            "test",
            "--test",
            "probes",
            "credentials_and_persistence_are_blocked",
            "--",
            "--exact",
        ],
    );
    assert!(
        !out.status.success(),
        "{reason}:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(target_os = "macos")]
fn probe_trust(case: &str) {
    let file = std::env::var_os("SSL_CERT_FILE");
    let dir = std::env::var_os("SSL_CERT_DIR");
    let receipt = std::env::var_os("PROBE_GRANTED_WRITE").unwrap();
    assert_eq!(
        std::env::var_os("STOW_IN_SANDBOX").is_some(),
        case != "host"
    );
    match case {
        "host" | "export" | "write" => {
            assert!(dir.is_none());
            if case == "host" {
                assert!(file.is_none());
            } else {
                let path = file.expect("exported trust bundle");
                let error = std::fs::OpenOptions::new()
                    .write(true)
                    .open(path)
                    .unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                if case == "write" {
                    return;
                }
            }
            let mut roots = rustls_native_certs::load_native_certs();
            assert!(roots.errors.is_empty(), "{:?}", roots.errors);
            assert!(!roots.certs.is_empty(), "no public trust roots in {case}");
            roots
                .certs
                .sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
            let certificates: Vec<&[u8]> = roots.certs.iter().map(AsRef::as_ref).collect();
            std::fs::write(receipt, serde_json::to_vec(&certificates).unwrap()).unwrap();
        }
        "file" => {
            assert_eq!(file, Some(receipt));
            assert!(dir.is_none());
        }
        "dir" => {
            assert_eq!(
                dir.as_deref(),
                Path::new(&receipt).parent().map(Path::as_os_str)
            );
            assert!(file.is_none());
        }
        "offline" => assert!(file.is_none() && dir.is_none()),
        other => panic!("unknown trust probe {other}"),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_test_runner_preserves_public_trust() {
    if let Ok(case) = std::env::var("PROBE_TRUST") {
        probe_trust(&case);
        return;
    }
    let fx = ProbeFixture::new();
    let run = |mode: &str, case: &str| {
        let mut cmd = fx.stow(Some(mode));
        cmd.arg("test-runner")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "macos_test_runner_preserves_public_trust"])
            .env_remove("SSL_CERT_FILE")
            .env_remove("SSL_CERT_DIR")
            .env("PROBE_TRUST", case);
        match case {
            "file" => {
                cmd.env("SSL_CERT_FILE", &fx.granted_file);
            }
            "dir" => {
                cmd.env("SSL_CERT_DIR", fx.granted_file.parent().unwrap());
            }
            _ => {}
        }
        assert_ok(case, &cmd.output().unwrap());
    };
    run("off", "host");
    let expected = std::fs::read(&fx.granted_file).unwrap();
    for mode in ["pure", "protect"] {
        std::fs::remove_file(&fx.granted_file).unwrap();
        run(mode, "export");
        assert_eq!(std::fs::read(&fx.granted_file).unwrap(), expected);
        run(mode, "file");
        run(mode, "dir");
    }
    // This grant contains both the receipt and the isolated Cargo home.
    let parent = fx.cargo_home.parent().unwrap();
    support::write_global_config(&[&fx.home], &ProbeFixture::config(parent, false));
    run("pure", "export");
    let trust = fx.cargo_home.join("stow/trust");
    let bundles = std::fs::read_dir(trust)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let [bundle] = bundles.as_slice() else {
        panic!("expected one public trust bundle")
    };
    support::write_global_config(&[&fx.home], &ProbeFixture::config(&bundle.path(), false));
    run("pure", "write");
    support::write_global_config(&[&fx.home], &ProbeFixture::config(&fx.cargo_home, true));
    run("pure", "offline");
}

#[test]
fn plain_cargo_test_sandboxes_in_protect_and_pure_modes_while_cargo_run_passes_through() {
    let fx = ProbeFixture::new();
    assert_ok(
        "default cargo test target environment",
        &fx.run_cargo(None, &["test", "--lib", "target_environment"]),
    );

    // 1. Default mode is `off`: `STOW_PROBE_SECRET_TOKEN` passes through
    // unconfined so `credentials_and_persistence_are_blocked` fails.
    assert_unsandboxed_secret_visible(
        &fx,
        None,
        "default test sandbox mode must be off and let STOW_PROBE_SECRET_TOKEN through",
    );

    // 2. Opt-in `protect` mode (macOS/Linux): loopback, temp dir, proxy
    // loopback bypass, and credential/persistence protections hold.
    #[cfg(not(windows))]
    {
        let mut protect_cmd = fx.cargo(Some("protect"));
        protect_cmd.env("PROBE_EXPECT_HTTP_PROXY", "1").args([
            "test",
            "--test",
            "probes",
            "loopback_and_temp_work",
            "--",
            "--exact",
        ]);
        let protect_out = protect_cmd.output().expect("run cargo");
        assert_ok("protect test sandbox loopback_and_temp_work", &protect_out);
        #[cfg(unix)]
        fx.check_cleanup();

        let cred_out = fx.run_cargo(
            Some("protect"),
            &[
                "test",
                "--test",
                "probes",
                "credentials_and_persistence_are_blocked",
                "--",
                "--exact",
            ],
        );
        assert_ok(
            "protect test sandbox credentials_and_persistence_are_blocked",
            &cred_out,
        );
        assert_eq!(
            std::fs::read_to_string(&fx.persist_file).expect("read .zshrc"),
            "# original\n"
        );
    }

    // 3. Opt-in `pure` mode: both integration tests (`CARGO_TARGET_TMPDIR` set)
    // and unit tests (`--lib`, without `CARGO_TARGET_TMPDIR`) are sandboxed;
    // global cargo config and workspace writes are denied at the kernel level,
    // while TMPDIR, CARGO_TARGET_TMPDIR, explicit `[test_sandbox] write`
    // grants, and loopback still work.
    assert_ok(
        "pure test sandbox (--lib unit test)",
        &fx.run_cargo(Some("pure"), &["test", "--lib"]),
    );
    let mut pure_probes = fx.cargo(Some("pure"));
    pure_probes
        .env("PROBE_EXPECT_HTTP_PROXY", "1")
        .args(["test", "--test", "probes"]);
    assert_ok(
        "pure test sandbox",
        &pure_probes.output().expect("run cargo"),
    );
    #[cfg(unix)]
    fx.check_cleanup();
    assert_eq!(
        std::fs::read_to_string(&fx.home_cargo_cfg).expect("read home cargo config"),
        "[build]\n"
    );
    assert!(
        !fx.ws_probe_file.exists(),
        "workspace file must not be created"
    );
    assert_eq!(
        std::fs::read_to_string(&fx.granted_file).expect("read granted file"),
        "ok"
    );

    // 4. `cargo run` passes through unconfined even when `STOW_TEST_SANDBOX=pure`.
    assert_ok(
        "cargo run under stow-test-runner",
        &fx.run_cargo(Some("pure"), &["run"]),
    );
    assert_eq!(
        std::fs::read_to_string(&fx.run_file).expect("read cargo run file"),
        "from-cargo-run\n"
    );

    // 5. `STOW_TEST_SANDBOX=off` disables the test sandbox: the secret env var
    // is visible again and the probe that expects it stripped must fail.
    assert_unsandboxed_secret_visible(
        &fx,
        Some("off"),
        "STOW_TEST_SANDBOX=off should disable sandboxing and let STOW_PROBE_SECRET_TOKEN through",
    );

    assert_stow_test_is_pure(&fx);
    #[cfg(unix)]
    assert_offline_test_directory(&fx);
}

// BuildSandbox supplies the test directory when the inner runner sees
// STOW_IN_SANDBOX and skips creating a nested sandbox.
fn assert_stow_test_is_pure(fx: &ProbeFixture) {
    assert_ok(
        "stow test in pure mode",
        &fx.run_stow(
            Some("pure"),
            &["test", "--no-remote-cache", "--test", "probes"],
        ),
    );
    assert_eq!(
        std::fs::read_to_string(&fx.home_cargo_cfg)
            .expect("read home cargo config after stow test"),
        "[build]\n"
    );
    assert!(
        !fx.ws_probe_file.exists(),
        "workspace file must not be created under stow test pure mode"
    );
    #[cfg(unix)]
    fx.check_cleanup();
}

#[cfg(unix)]
fn assert_offline_test_directory(fx: &ProbeFixture) {
    support::write_global_config(
        &[&fx.home],
        &ProbeFixture::config(fx.granted_file.parent().unwrap(), true),
    );
    assert_ok(
        "offline pure test sandbox",
        &fx.run_cargo(
            Some("pure"),
            &["test", "--test", "probes", "loopback_and_temp_work"],
        ),
    );
    fx.check_cleanup();
}
