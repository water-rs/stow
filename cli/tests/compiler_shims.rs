//! `CC_<target>`/`CXX_<target>` and `CMAKE_*_COMPILER_LAUNCHER` have
//! different calling conventions, and using one shim for both breaks every
//! C build.
//!
//! A *launcher* receives the program to run as its first argument. `CC` and
//! `CXX` do not — they are invoked with compiler arguments only, so a
//! launcher-shaped shim tries to execute the first compiler flag. Under `CC`
//! that turns every cc-rs probe into `configure: error: C compiler cannot
//! create executables`.

use std::path::Path;
use std::process::Command;

// The shared fixture carries helpers this test does not call; each
// integration binary lints them per target.
#[allow(dead_code)]
mod build_fixture;
mod support;

use build_fixture::refused_url;
use support::{denied_registry, hermetic_stow_env};

fn setup_in(dir: &Path) -> toml::Value {
    let cargo_home = dir.join("cargo-home");
    let mut setup = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    setup
        .arg("setup")
        .arg("--yes")
        .current_dir(dir)
        .env("CARGO_HOME", &cargo_home);
    // Setup loads `StowConfig::load` and installs tools under the
    // resolved home — the sealed home keeps the developer's `~/.stow`,
    // user-level stow config and exported compiler variables out of it
    // (stow#800).
    let home = dir.join("stow-home");
    hermetic_stow_env(
        &mut setup,
        &denied_registry(),
        &home.join("stow-cache"),
        &home,
    );
    let status = setup.status().expect("run stow-cli setup");
    assert!(status.success(), "stow-cli setup failed");
    let config = std::fs::read_to_string(cargo_home.join("config.toml"))
        .expect("read generated cargo config.toml");
    toml::from_str(&config).expect("parse generated cargo config.toml")
}

/// Cargo's `[env]` entries are tables — the value lives under `.value`.
fn env_value<'a>(config: &'a toml::Value, key: &str) -> Option<&'a str> {
    config
        .get("env")
        .and_then(|env| env.get(key))
        .and_then(|entry| entry.get("value"))
        .and_then(toml::Value::as_str)
}

/// The value of the `cc` crate's target-scoped `CC`/`CXX` key setup wrote —
/// exactly one `[env]` entry starts with `<base>_`, and a bare `<base>`
/// entry must never be written.
fn scoped_env_value<'a>(config: &'a toml::Value, base: &str) -> &'a str {
    let env = config.get("env").expect("generated config has no [env]");
    assert!(
        env.get(base).is_none(),
        "bare {base} entry must not be written — it hijacks every target"
    );
    let matches: Vec<&str> = env
        .as_table()
        .expect("[env] is a table")
        .iter()
        .filter(|(key, _)| key.starts_with(&format!("{base}_")))
        .filter_map(|(_, entry)| entry.get("value").and_then(toml::Value::as_str))
        .collect();
    match matches.as_slice() {
        [value] => value,
        _ => panic!("expected exactly one scoped {base}_* entry, got {matches:?}"),
    }
}

/// The compiler the `CC` shim will exec for this probe: the recorded
/// `STOW_REAL_CC` when setup saw one, else the per-invocation resolution —
/// `cl.exe` under an msvc toolchain, `cc` elsewhere.
fn resolved_cc(config: &toml::Value) -> String {
    if let Some(recorded) = env_value(config, "STOW_REAL_CC") {
        return recorded.to_owned();
    }
    if cfg!(windows) {
        "cl.exe".to_owned()
    } else {
        "cc".to_owned()
    }
}

/// The shims live under the cargo home that was configured — one
/// directory per stow binary — so an isolated `CARGO_HOME` isolates its
/// shims and no second install re-points them (stow#645).
#[test]
fn the_shims_live_under_the_cargo_home() {
    let dir = support::tempdir().expect("temp dir");
    let cargo_home = dir.path().join("cargo-home");
    let config = setup_in(dir.path());
    let rustc_wrapper = config
        .get("build")
        .and_then(|build| build.get("rustc-wrapper"))
        .and_then(toml::Value::as_str)
        .expect("generated config has no rustc-wrapper");
    let shims_dir = cargo_home.join("stow").join("shims");
    assert!(
        Path::new(rustc_wrapper).starts_with(&shims_dir),
        "rustc-wrapper {rustc_wrapper} is not under {}",
        shims_dir.display()
    );
    assert!(
        Path::new(rustc_wrapper).exists(),
        "the rustc-wrapper shim {rustc_wrapper} does not exist"
    );
}

#[test]
fn cc_is_invoked_with_compiler_arguments_only() {
    let dir = support::tempdir().expect("temp dir");
    let config = setup_in(dir.path());

    let recorded = env_value(&config, "STOW_REAL_CC").map(str::to_owned);
    let real_cc = resolved_cc(&config);
    // A toolchain the runner does not have cannot be probed — but on
    // Windows the shim resolves `cl.exe` through find-msvc-tools, not
    // PATH, so an absent `cl.exe` there is exactly what the probe covers
    // rather than a reason to skip.
    let resolvable_on_path =
        cfg!(windows) || Command::new(&real_cc).arg("--version").output().is_ok();
    if !resolvable_on_path {
        return;
    }

    std::fs::write(dir.path().join("probe.c"), "int main(void) { return 0; }\n")
        .expect("write probe source");
    let object = dir.path().join(if cfg!(windows) {
        "probe.obj"
    } else {
        "probe.o"
    });

    // Exactly how cc-rs calls it: no leading executable positional, and the
    // flag shape its family detection emits — `-Fo` for an MSVC `cl`, `-o`
    // for anything GNU-shaped.
    let stem = Path::new(&real_cc)
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_lowercase());
    let msvc_family = stem.is_some_and(|stem| stem == "cl" || stem.contains("clang-cl"));
    let mut command = Command::new(scoped_env_value(&config, "CC"));
    // The shim re-enters `stow-cli`, which reads the stow config — the
    // sealed home keeps the developer's `~/.stow` out of it (stow#800).
    let home = dir.path().join("stow-home");
    // The shim's compile is answered by the daemon, which this test starts
    // under its home and stops with it.
    let _daemon = support::PrivateDaemon::in_home(&home);
    hermetic_stow_env(
        &mut command,
        &refused_url(),
        &home.join("stow-cache"),
        &home,
    );
    // Not run by a cargo: the test process owns the build, and the `CARGO`
    // the test runner leaves in the environment names a process that is
    // not among the shim's ancestors.
    command.env_remove("CARGO");
    // What cargo sets for a build script, which is what a C compiler runs
    // under: the daemon lays the session's roots out from `OUT_DIR` and
    // takes the toolchain from `RUSTC`.
    command
        .env(
            "OUT_DIR",
            dir.path()
                .join("target")
                .join("debug")
                .join("build")
                .join("probe-0123456789abcdef")
                .join("out"),
        )
        .env("RUSTC", "rustc");
    if msvc_family {
        command.arg(format!("-Fo{}", object.display()));
    } else {
        command.arg("-o").arg(&object);
    }
    command
        .arg("-c")
        .arg("probe.c")
        .current_dir(dir.path())
        // The real build gets TARGET from cargo; without it the shim's msvc
        // resolution keys on the host arch — same answer on this runner.
        .env("TARGET", host_triple());
    if let Some(recorded) = &recorded {
        command.env("STOW_REAL_CC", recorded);
    } else {
        command.env_remove("STOW_REAL_CC");
    }
    let status = command.status().expect("run the CC shim");

    assert!(status.success(), "the CC shim failed to compile a probe");
    assert!(object.exists(), "the CC shim produced no object file");
}

#[test]
fn the_launcher_and_the_compilers_are_three_different_shims() {
    let dir = support::tempdir().expect("temp dir");
    let config = setup_in(dir.path());

    let cc = scoped_env_value(&config, "CC");
    let cxx = scoped_env_value(&config, "CXX");
    let launcher = env_value(&config, "CMAKE_C_COMPILER_LAUNCHER").expect("launcher entry");

    assert_ne!(cc, launcher, "CC must not be the launcher-shaped shim");
    assert_ne!(cxx, launcher, "CXX must not be the launcher-shaped shim");
    assert_ne!(cc, cxx, "CC and CXX must exec different real compilers");
    assert_eq!(
        launcher,
        env_value(&config, "CMAKE_CXX_COMPILER_LAUNCHER").expect("cxx launcher entry"),
        "both CMake launcher variables take the same launcher shim"
    );
}

#[test]
fn an_explicit_toolchain_survives_setup() {
    let dir = support::tempdir().expect("temp dir");
    let cargo_home = dir.path().join("cargo-home");
    let mut setup = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    setup
        .arg("setup")
        .arg("--yes")
        .current_dir(dir.path())
        .env("CARGO_HOME", &cargo_home);
    let home = dir.path().join("stow-home");
    hermetic_stow_env(
        &mut setup,
        &denied_registry(),
        &home.join("stow-cache"),
        &home,
    );
    let status = setup
        .env("CC", "/usr/bin/clang")
        .env("CXX", "/usr/bin/clang++")
        // Setup runs inside a stow-wired build with these already exported;
        // the test asserts the *injected* toolchain is what gets recorded.
        .env_remove("STOW_REAL_CC")
        .env_remove("STOW_REAL_CXX")
        .status()
        .expect("run stow-cli setup");
    assert!(status.success(), "stow-cli setup failed");
    let config: toml::Value = toml::from_str(
        &std::fs::read_to_string(cargo_home.join("config.toml"))
            .expect("read generated cargo config.toml"),
    )
    .expect("parse generated cargo config.toml");

    // Overwriting CC/CXX without recording them would silently drop the
    // caller's compiler choice.
    assert_eq!(env_value(&config, "STOW_REAL_CC"), Some("/usr/bin/clang"));
    assert_eq!(
        env_value(&config, "STOW_REAL_CXX"),
        Some("/usr/bin/clang++")
    );
}

#[cfg(unix)]
struct DirectCcHarness {
    dir: support::TempDir,
    cc_shim: String,
    home: std::path::PathBuf,
    cache_dir: std::path::PathBuf,
    daemon: support::PrivateDaemon,
    log_file: std::path::PathBuf,
    counting_cc: std::path::PathBuf,
    out_dir: std::path::PathBuf,
}

#[cfg(unix)]
impl DirectCcHarness {
    fn new() -> Option<Self> {
        use std::os::unix::fs::PermissionsExt as _;

        if Command::new("cc").arg("--version").output().is_err() {
            return None;
        }
        let dir = support::tempdir().expect("temp dir");
        let config = setup_in(dir.path());
        let cc_shim = scoped_env_value(&config, "CC").to_owned();
        let home = dir.path().join("stow-home");
        let cache_dir = home.join("stow-cache");
        let daemon = support::PrivateDaemon::in_home(&home);
        let log_file = dir.path().join("cc-calls.log");
        let counting_cc = dir.path().join("counting-cc.sh");
        std::fs::write(
            &counting_cc,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec cc \"$@\"\n",
                log_file.display()
            ),
        )
        .expect("write counting-cc.sh");
        std::fs::set_permissions(&counting_cc, std::fs::Permissions::from_mode(0o755))
            .expect("chmod counting-cc.sh");
        let out_dir = dir
            .path()
            .join("target")
            .join("debug")
            .join("build")
            .join("direct-0123456789abcdef")
            .join("out");
        std::fs::create_dir_all(&out_dir).expect("create out_dir");
        Some(Self {
            dir,
            cc_shim,
            home,
            cache_dir,
            daemon,
            log_file,
            counting_cc,
            out_dir,
        })
    }

    fn run_cc(&self, args: &[&str]) {
        let mut command = Command::new(&self.cc_shim);
        hermetic_stow_env(&mut command, &refused_url(), &self.cache_dir, &self.home);
        command
            .env_remove("CARGO")
            .env("OUT_DIR", &self.out_dir)
            .env("RUSTC", "rustc")
            .env("TARGET", host_triple())
            .env("STOW_REAL_CC", &self.counting_cc)
            .current_dir(self.dir.path())
            .args(args);
        let output = command.output().expect("run stow-cc");
        assert!(
            output.status.success(),
            "stow-cc failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(&self.log_file)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// End-to-end daemon + `stow-cc` direct-mode verification with a counting
/// compiler wrapper: warm hit serves `.o` and `-MMD -MF` depfile with ZERO
/// compiler spawns, header edits invalidate direct mode without re-running
/// `--version`, and `__DATE__` bypasses direct mode safely.
#[cfg(unix)]
#[test]
fn cc_direct_mode_skips_version_and_preprocess_on_warm_hit() {
    let Some(fx) = DirectCcHarness::new() else {
        return;
    };
    let header = fx.dir.path().join("defs.h");
    let source = fx.dir.path().join("demo.c");
    std::fs::write(&header, "#define ANSWER 42\n").expect("write defs.h");
    std::fs::write(
        &source,
        "#include \"defs.h\"\nint answer(void) { return ANSWER; }\n",
    )
    .expect("write demo.c");

    let object = fx.out_dir.join("demo.o");
    let depfile = fx.out_dir.join("deps").join("demo.d");
    let obj_str = object.to_str().expect("utf8 object");
    let dep_str = depfile.to_str().expect("utf8 depfile");
    let compile_args = ["-O2", "-MMD", "-MF", dep_str, "-c", "demo.c", "-o", obj_str];

    // 1) Cold compile stores `.o` + direct manifest.
    fx.run_cc(&compile_args);
    assert!(object.exists() && depfile.exists());
    assert_eq!(
        fx.daemon
            .wait_log_lines("stored C/C++ compilation", 1)
            .len(),
        1,
        "cold compile must store C/C++ object"
    );
    let cold_calls = fx.calls();
    assert_eq!(cold_calls.len(), 4, "cold calls: {cold_calls:?}");

    // 2) Warm rebuild after deleting outputs: DIRECT HIT with ZERO cc spawns.
    std::fs::remove_dir_all(&fx.out_dir).expect("clean out_dir");
    std::fs::create_dir_all(&fx.out_dir).expect("recreate out_dir");
    fx.run_cc(&compile_args);
    assert!(object.exists() && depfile.exists());
    let dep_text = std::fs::read_to_string(&depfile).expect("read depfile");
    assert!(dep_text.contains("defs.h") && dep_text.contains(&format!("{obj_str}:")));
    assert_eq!(
        fx.daemon
            .wait_log_lines("served C/C++ compilation", 1)
            .len(),
        1,
        "warm rebuild must serve from cache"
    );
    let after_hit = fx.calls();
    assert_eq!(
        after_hit.len(),
        cold_calls.len(),
        "warm direct hit must spawn ZERO compiler processes: {:?}",
        &after_hit[cold_calls.len()..]
    );

    // 3) Edit included header: direct mode misses, falls back to -E + -c (NO --version).
    std::fs::write(&header, "#define ANSWER 100\n").expect("modify defs.h");
    fx.run_cc(&compile_args);
    assert!(
        fx.daemon
            .wait_log_lines("stored C/C++ compilation", 2)
            .len()
            >= 2
    );
    let edit_calls = &fx.calls()[after_hit.len()..];
    assert_eq!(edit_calls.len(), 2, "edit calls: {edit_calls:?}");
    assert!(
        !edit_calls
            .iter()
            .any(|call| call.contains("--version") || call.contains("-dumpmachine"))
    );

    // 4) Source using `__DATE__` skips direct mode safely (runs -E, no --version).
    let date_src = fx.dir.path().join("dated.c");
    std::fs::write(&date_src, "const char *d(void) { return __DATE__; }\n").expect("write dated.c");
    let date_obj = fx.out_dir.join("dated.o");
    let date_args = ["-c", "dated.c", "-o", date_obj.to_str().expect("utf8")];
    fx.run_cc(&date_args);
    assert!(
        fx.daemon
            .wait_log_lines("stored C/C++ compilation", 3)
            .len()
            >= 3
    );
    let after_dated_first = fx.calls().len();
    std::fs::remove_file(&date_obj).expect("remove dated.o");
    fx.run_cc(&date_args);
    assert!(date_obj.exists());
    let dated_second = &fx.calls()[after_dated_first..];
    assert!(dated_second.iter().any(|call| call.contains("-E")));
    assert!(
        !dated_second
            .iter()
            .any(|call| call.contains("--version") || call.contains("-dumpmachine"))
    );
}

/// The rustc host triple, the same answer `stow setup` scopes `CC`/`CXX`
/// under — `TARGET` is what the shim reads to pick the msvc toolchain.
fn host_triple() -> String {
    let output = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .arg("-vV")
        .output()
        .expect("run rustc -vV");
    String::from_utf8(output.stdout)
        .expect("rustc -vV is utf8")
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("rustc -vV reports a host")
        .to_owned()
}

/// The target stays wasm while the build dependency evaluates host cfg.
/// No rustc compilation is needed for a Cargo unit graph.
#[test]
fn a_runner_probe_changes_host_dependencies_without_changing_the_target() {
    let dir = support::tempdir().unwrap();
    let root = dir.path();
    let manifest = |name: &str| {
        serde_json::json!({
            "package": {"name":name,"version":"0.1.0","edition":"2021"}
        })
    };
    let mut consumer = manifest("consumer");
    consumer["build-dependencies"] = serde_json::json!({"probe": {"path":"probe"}});
    let mut probe = manifest("probe");
    probe["target"] = serde_json::json!({
        "cfg(target_arch = \"aarch64\")": {"dependencies":{"arm_only":{"path":"../arm_only"}}}
    });
    for (path, content) in [
        ("", consumer),
        ("probe", probe),
        ("arm_only", manifest("arm_only")),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.join("src")).unwrap();
        std::fs::write(path.join("src/lib.rs"), "").unwrap();
        std::fs::write(path.join("Cargo.toml"), toml::to_string(&content).unwrap()).unwrap();
    }
    std::fs::write(root.join("build.rs"), "fn main() {}").unwrap();
    for (host, arm) in [
        ("x86_64-unknown-linux-gnu", false),
        ("aarch64-unknown-linux-gnu", true),
    ] {
        let wrapper = root.join(format!(
            "{}{host}{}",
            stow_types::host_probe::STEM_PREFIX,
            std::env::consts::EXE_SUFFIX
        ));
        reflink_copy::reflink_or_copy(env!("CARGO_BIN_EXE_stow-cli"), &wrapper).unwrap();
        let output = support::cargo_command(&root.join("stow-home"))
            .current_dir(root)
            .args([
                "build",
                "--unit-graph",
                "-Z",
                "unstable-options",
                "--offline",
                "--target",
                "wasm32-unknown-unknown",
            ])
            .env(stow_cli::CARGO_CHANNEL_OVERRIDE, "nightly")
            .env("CARGO_HOME", root.join("cargo"))
            .env("CARGO_TARGET_DIR", root.join("target"))
            .env("CARGO_CACHE_RUSTC_INFO", "0")
            .env("RUSTC_WRAPPER", "")
            .env("RUSTC_WORKSPACE_WRAPPER", wrapper)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let graph: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let units = graph["units"].as_array().unwrap();
        assert!(units.iter().any(|unit| unit["target"]["name"] == "consumer"
            && unit["platform"] == "wasm32-unknown-unknown"));
        assert!(units.iter().any(|unit| unit["target"]["name"] == "probe"));
        assert_eq!(
            units
                .iter()
                .any(|unit| unit["target"]["name"] == "arm_only"),
            arm,
            "{host}"
        );
    }
}
