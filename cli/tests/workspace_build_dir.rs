//! `stow setup` places each workspace's build directory under stow's
//! cache root (stow#1538): a plain `cargo build` afterwards writes its
//! intermediates there and its final artifacts in the project's `target`,
//! and a build directory the user configured is left alone.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use support::{PrivateDaemon, denied_registry, hermetic_stow_env};

struct Machine {
    project: support::TempDir,
    /// The cargo home lives beside the project, never inside it, as it does
    /// for a user (and in the other sandbox tests): the sandbox grants the
    /// project's sources read-only, and the wrapper shims under the cargo
    /// home must stay executable.
    _cargo_home_dir: support::TempDir,
    cargo_home: PathBuf,
    home: PathBuf,
    cache: PathBuf,
}

impl Machine {
    fn new() -> Self {
        let project = support::tempdir().expect("project dir");
        let home = project.path().join("stow-home");
        let cache = home.join("stow-cache");
        let cargo_home_dir = support::tempdir().expect("cargo home dir");
        let cargo_home = cargo_home_dir.path().join("cargo-home");
        std::fs::create_dir_all(project.path().join("src")).expect("src dir");
        std::fs::write(
            project.path().join("Cargo.toml"),
            "[package]\nname = \"placed\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("manifest");
        std::fs::write(
            project.path().join("src").join("lib.rs"),
            "pub fn one() -> u8 { 1 }\n",
        )
        .expect("lib");
        // No remote: the build under test reaches nothing, and setup
        // fetches no index slice.
        support::write_global_config(&[&home], "[cache]\nremote = false\n");
        Self {
            project,
            _cargo_home_dir: cargo_home_dir,
            cargo_home,
            home,
            cache,
        }
    }

    fn dir(&self) -> &Path {
        self.project.path()
    }

    fn hermetic(&self, command: &mut Command) {
        hermetic_stow_env(command, &denied_registry(), &self.cache, &self.home);
        command
            .current_dir(self.dir())
            .env("CARGO_HOME", &self.cargo_home)
            // Layout tests inspect intermediates after the session ends.
            .env("STOW_BUILD_DIR_MIN_FREE_BYTES", "0")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("RUSTC_WRAPPER");
    }

    fn setup(&self, configure: impl FnOnce(&mut Command)) -> Output {
        let mut setup = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
        setup.arg("setup");
        self.hermetic(&mut setup);
        configure(&mut setup);
        let output = setup.output().expect("run stow-cli setup");
        assert!(
            output.status.success(),
            "stow setup failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// A plain `cargo build`: the wiring is only what setup wrote into
    /// the cargo home. Returns the running daemon guard so any FUSE mount over
    /// `<cache_dir>/build-dir/` stays mounted while the caller inspects it.
    fn cargo_build(&self) -> PrivateDaemon {
        let daemon = PrivateDaemon::in_home(&self.home);
        let mut build = support::cargo_command(&self.home);
        self.hermetic(&mut build);
        build.arg("build").env("CARGO_INCREMENTAL", "0");
        let output = support::output_after_session(&mut build, &self.home);
        assert!(
            output.status.success(),
            "cargo build failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        daemon
    }

    /// The build directory cargo reports for the workspace in `dir`, its
    /// template expanded.
    fn reported_build_dir(&self, dir: &Path) -> PathBuf {
        let mut metadata = support::cargo_command(&self.home);
        metadata.args(["metadata", "--format-version", "1", "--no-deps"]);
        self.hermetic(&mut metadata);
        let output = metadata
            .current_dir(dir)
            .output()
            .expect("run cargo metadata");
        assert!(
            output.status.success(),
            "cargo metadata failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let metadata: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("parse cargo metadata");
        PathBuf::from(
            metadata["build_directory"]
                .as_str()
                .expect("cargo reports build_directory"),
        )
    }

    fn global_config(&self) -> toml::Value {
        let text = std::fs::read_to_string(self.cargo_home.join("config.toml"))
            .expect("read the written cargo config");
        toml::from_str(&text).expect("parse the written cargo config")
    }
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

fn build_dir_of(config: &toml::Value) -> Option<&str> {
    config.get("build")?.get("build-dir")?.as_str()
}

#[test]
fn setup_places_intermediates_under_stows_cache_and_artifacts_in_target() {
    let machine = Machine::new();
    let output = machine.setup(|_| {});

    let config = machine.global_config();
    let written = build_dir_of(&config).expect("setup wrote build.build-dir");
    let expected = machine
        .cache
        .join("build-dir")
        .join("{workspace-path-hash}");
    assert_eq!(Path::new(written), expected);
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(&format!("build-dir: {written}")),
        "setup did not report the build directory:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );

    let _daemon = machine.cargo_build();

    let intermediates = files_under(&machine.cache.join("build-dir"));
    assert!(
        intermediates
            .iter()
            .any(|path| path.extension().is_some_and(|ext| ext == "rlib")),
        "no intermediates under {}",
        machine.cache.join("build-dir").display()
    );
    let target = machine.dir().join("target");
    let artifact = target.join("debug").join("libplaced.rlib");
    assert!(
        artifact.is_file(),
        "no final artifact {}",
        artifact.display()
    );
    let leaked: Vec<_> = files_under(&target)
        .into_iter()
        .filter(|path| path != &artifact)
        .filter(|path| {
            path.strip_prefix(target.join("debug"))
                .is_ok_and(|rest| rest.starts_with("build") || rest.starts_with("deps"))
        })
        .collect();
    assert!(
        leaked.is_empty(),
        "intermediates were written under target: {leaked:?}"
    );
}

#[test]
fn low_space_collects_the_placed_directory_only_after_the_build() {
    let machine = Machine::new();
    machine.setup(|_| {});
    let dir = machine.reported_build_dir(machine.dir());
    let daemon = PrivateDaemon::in_home(&machine.home);
    let mut build = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    machine.hermetic(&mut build);
    let output = build
        .arg("build")
        .env("STOW_BUILD_DIR_MIN_FREE_BYTES", u64::MAX.to_string())
        .output()
        .expect("run stow build under disk pressure");
    assert!(
        output.status.success(),
        "stow build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    daemon.wait_log_lines("collected build directories after session", 1);
    assert!(!dir.exists());
    assert!(machine.dir().join("target/debug/libplaced.rlib").is_file());
}

#[test]
fn setup_run_again_keeps_one_stow_build_dir_entry() {
    let machine = Machine::new();
    machine.setup(|_| {});
    let once = std::fs::read_to_string(machine.cargo_home.join("config.toml")).expect("read");
    machine.setup(|_| {});
    let twice = std::fs::read_to_string(machine.cargo_home.join("config.toml")).expect("read");
    assert_eq!(once, twice);
    assert_eq!(twice.matches("build-dir =").count(), 1);
}

#[test]
fn a_project_build_directory_wins_for_that_project_and_not_for_setup() {
    let machine = Machine::new();
    let mine = machine.dir().join("my-build-dir");
    std::fs::create_dir_all(machine.dir().join(".cargo")).expect("project .cargo");
    std::fs::write(
        machine.dir().join(".cargo").join("config.toml"),
        format!(
            "[build]\nbuild-dir = {}\n",
            toml::Value::String(mine.to_str().expect("utf-8 path").to_owned())
        ),
    )
    .expect("project config");

    let output = machine.setup(|_| {});

    // A project's config ranks above the global one, so setup still
    // places the global key for every other project.
    let config = machine.global_config();
    assert!(
        build_dir_of(&config).is_some_and(|dir| dir.ends_with("{workspace-path-hash}")),
        "setup skipped the global key: {config:?}"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("left alone"));

    let _daemon = machine.cargo_build();
    assert!(
        !files_under(&mine).is_empty(),
        "the project's build directory was not used"
    );
    assert!(
        files_under(&machine.cache.join("build-dir")).is_empty(),
        "stow's build directory was used despite the project's"
    );
}

#[test]
fn a_build_directory_in_the_global_config_is_kept_and_reported() {
    let machine = Machine::new();
    let mine = machine.dir().join("my-global-build-dir");
    std::fs::create_dir_all(&machine.cargo_home).expect("cargo home");
    std::fs::write(
        machine.cargo_home.join("config.toml"),
        format!(
            "[build]\nbuild-dir = {}\n",
            toml::Value::String(mine.to_str().expect("utf-8 path").to_owned())
        ),
    )
    .expect("global config");

    let output = machine.setup(|_| {});

    assert_eq!(
        build_dir_of(&machine.global_config()),
        mine.to_str(),
        "setup replaced the user's build directory"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("already configured, left alone") && stdout.contains("my-global-build-dir"),
        "setup did not report the user's build directory:\n{stdout}"
    );

    let _daemon = machine.cargo_build();
    assert_ne!(files_under(&mine), [] as [std::path::PathBuf; 0]);
    assert_eq!(
        files_under(&machine.cache.join("build-dir")),
        [] as [std::path::PathBuf; 0]
    );
}

/// `stow build` at the default isolation level grants the placed build
/// directory: a build script writes its `OUT_DIR` there and the crate
/// builds.
#[test]
fn a_sandboxed_stow_build_with_a_build_script_uses_the_placed_build_directory() {
    sandboxed_build_script_build(None);
}

/// Under `strict` the grant is exactly this workspace's build directory:
/// a build script cannot write another workspace's.
#[test]
fn a_strict_build_script_cannot_write_another_workspaces_build_directory() {
    let outcome = sandboxed_build_script_build(Some("strict"));
    assert_eq!(
        outcome, "denied",
        "the first workspace's build script could write the second's build directory"
    );
}

/// Set up a machine, build a crate with a build script through `stow
/// build` (at `isolation` when given), and return what the script's attempt
/// to write a second workspace's build directory came to — which a build
/// whose sandbox leaves the machine open does not restrict.
fn sandboxed_build_script_build(isolation: Option<&str>) -> String {
    let machine = Machine::new();
    machine.setup(|_| {});

    // A second workspace, whose build directory the first one's build
    // script must not be able to write: the grant is this workspace's own
    // directory, not the directory that holds every workspace's.
    let other = support::tempdir().expect("second workspace");
    std::fs::create_dir_all(other.path().join("src")).expect("src dir");
    std::fs::write(
        other.path().join("Cargo.toml"),
        "[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    std::fs::write(other.path().join("src").join("lib.rs"), "").expect("lib");
    let other_build_dir = machine.reported_build_dir(other.path());
    let first_build_dir = machine.reported_build_dir(machine.dir());
    assert_ne!(other_build_dir, first_build_dir);
    std::fs::create_dir_all(&other_build_dir).expect("create the second build dir");

    std::fs::write(
        machine.dir().join("build.rs"),
        format!(
            "fn main() {{\n\
             let out = std::env::var(\"OUT_DIR\").expect(\"OUT_DIR\");\n\
             std::fs::write(std::path::Path::new(&out).join(\"gen.rs\"), \"pub fn two() -> u8 {{ 2 }}\\n\").expect(\"write gen.rs\");\n\
             let intruder = std::path::Path::new({other:?}).join(\"intruder\");\n\
             let outcome = if std::fs::write(&intruder, \"x\").is_ok() {{ \"written\" }} else {{ \"denied\" }};\n\
             std::fs::write(std::path::Path::new(&out).join(\"intruder-outcome\"), outcome).expect(\"write the outcome\");\n\
             }}\n",
            other = other_build_dir.to_str().expect("utf-8 path"),
        ),
    )
    .expect("build script");
    std::fs::write(
        machine.dir().join("src").join("lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
    )
    .expect("lib");

    let mut build = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    build.arg("build");
    if let Some(isolation) = isolation {
        build.args(["--isolation", isolation]);
    }
    machine.hermetic(&mut build);
    let output = build.output().expect("run stow-cli build");
    assert!(
        output.status.success(),
        "stow build failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        files_under(&machine.cache.join("build-dir"))
            .into_iter()
            .any(|path| path.file_name().is_some_and(|name| name == "gen.rs")),
        "the build script's OUT_DIR is not under the placed build directory"
    );
    assert!(
        machine
            .dir()
            .join("target")
            .join("debug")
            .join("libplaced.rlib")
            .is_file()
    );

    let outcome = files_under(&first_build_dir)
        .into_iter()
        .find(|path| {
            path.file_name()
                .is_some_and(|name| name == "intruder-outcome")
        })
        .expect("the build script recorded its outcome in its own build directory");
    let outcome = std::fs::read_to_string(outcome).expect("read the outcome");
    assert_eq!(
        other_build_dir.join("intruder").exists(),
        outcome == "written"
    );
    outcome
}

#[test]
fn a_build_directory_in_the_environment_is_kept_and_reported() {
    let machine = Machine::new();
    let output = machine.setup(|setup| {
        setup.env("CARGO_BUILD_BUILD_DIR", machine.dir().join("env-build-dir"));
    });

    assert_eq!(build_dir_of(&machine.global_config()), None);
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("already configured, left alone"),
        "setup did not report CARGO_BUILD_BUILD_DIR:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn setup_only_touches_active_cargo_home_when_home_and_cargo_home_are_overridden() {
    let root = support::tempdir().expect("tempdir");
    let real_home = root.path().join("real-home");
    let home_cargo = real_home.join(".cargo");
    std::fs::create_dir_all(&home_cargo).expect("create real ~/.cargo");
    let home_config = home_cargo.join("config.toml");
    let home_contents = "[build]\nrustc-wrapper = \"/Users/u/.cargo/stow/shims/abc/stow-rustc-wrapper\"\n\n[env]\nCC = \"/Users/u/.cargo/stow/shims/abc/stow-cc\"\n";
    std::fs::write(&home_config, home_contents).expect("seed ~/.cargo/config.toml");

    let project = real_home.join("coding/app");
    std::fs::create_dir_all(project.join("src")).expect("create project");
    std::fs::create_dir_all(project.join(".cargo")).expect("create project .cargo");
    let project_config = project.join(".cargo/config.toml");
    std::fs::write(&project_config, home_contents).expect("seed project .cargo/config.toml");
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    std::fs::write(project.join("src/lib.rs"), "pub fn ok() -> u8 { 1 }\n").expect("lib");

    let override_home = root.path().join("isolated-home");
    std::fs::create_dir_all(&override_home).expect("create isolated HOME");
    let cache = override_home.join("stow-cache");
    let isolated_cargo_home = root.path().join("isolated-cargo-home");
    support::write_global_config(&[&override_home], "[cache]\nremote = false\n");

    let mut setup = Command::new(env!("CARGO_BIN_EXE_stow-cli"));
    setup.args(["setup", "--yes", "--no-install-skill"]);
    hermetic_stow_env(&mut setup, &denied_registry(), &cache, &override_home);
    setup
        .current_dir(&project)
        .env("CARGO_HOME", &isolated_cargo_home)
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("RUSTC_WRAPPER");

    let output = setup.output().expect("run stow-cli setup");
    assert!(
        output.status.success(),
        "stow setup failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&home_config).expect("read ancestor ~/.cargo/config.toml"),
        home_contents,
        "stow setup modified ancestor ~/.cargo/config.toml"
    );
    assert_eq!(
        std::fs::read_to_string(&project_config).expect("read project .cargo/config.toml"),
        home_contents,
        "stow setup modified project .cargo/config.toml"
    );
    assert!(
        isolated_cargo_home.join("config.toml").is_file(),
        "stow setup did not write the isolated CARGO_HOME/config.toml"
    );
}

/// A fatal signal can freeze every daemon thread while a filesystem
/// request is outstanding. An independent server must still complete it.
#[cfg(target_os = "linux")]
#[test]
fn fuse_serves_a_stopped_daemon_and_detaches_after_its_death() {
    use std::time::{Duration, Instant};
    let mut machine = Machine::new();
    machine.cache = machine.home.join(".stow");
    let mount = machine.cache.join("build-dir");
    std::fs::create_dir_all(&mount).expect("prepare daemon's default build directory");
    machine.setup(|_| {});
    let daemon = machine.cargo_build();
    let mounted = || {
        std::fs::read_to_string("/proc/self/mountinfo")
            .expect("mountinfo")
            .lines()
            .any(|line| {
                line.contains(" - fuse.stow ") && line.split_whitespace().nth(4) == mount.to_str()
            })
    };
    // Native CoW and machines without FUSE do not use a server.
    if !mounted() {
        assert_eq!(
            daemon.log_lines("failed to mount Linux FUSE"),
            [] as [String; 0]
        );
        return;
    }
    let pids = daemon.serving_pids();
    let [pid] = pids.as_slice() else {
        panic!("expected one daemon, found {pids:?}")
    };
    let server: u32 = daemon.wait_log_lines("mounted Linux FUSE", 1)[0]
        .split_once("server_pid=")
        .expect("server pid")
        .1
        .split_whitespace()
        .next()
        .expect("pid")
        .parse()
        .expect("numeric pid");
    let server_pid = libc::pid_t::try_from(server).expect("server pid fits");
    // SAFETY: getsid only reads the session id of our mount server.
    assert_eq!(unsafe { libc::getsid(server_pid) }, server_pid);
    let signal = |sig| {
        let pid = libc::pid_t::try_from(*pid).expect("daemon pid");
        // SAFETY: this private daemon is owned by the test.
        assert_eq!(unsafe { libc::kill(pid, sig) }, 0);
    };
    let path = mount.join("while-stopped");
    let (tx, rx) = std::sync::mpsc::channel();
    let limit = Duration::from_secs(10);
    signal(libc::SIGSTOP);
    let deadline = Instant::now() + limit;
    while !std::fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("daemon state")
        .contains("State:\tT")
    {
        assert!(Instant::now() < deadline, "daemon did not stop");
        std::thread::yield_now();
    }
    let write = std::thread::spawn(move || tx.send(std::fs::write(path, b"still served")));
    let result = rx.recv_timeout(limit);
    signal(libc::SIGCONT);
    result
        .expect("FUSE was frozen with the daemon")
        .expect("FUSE write");
    write.join().expect("writer").expect("send result");
    daemon.crash();
    let deadline = Instant::now() + limit;
    while mounted() {
        assert!(Instant::now() < deadline, "mount survived its owner");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        std::fs::read(machine.cache.join("build-dir-backing/while-stopped"))
            .expect("persisted data"),
        b"still served"
    );
}
