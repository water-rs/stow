//! End-to-end integration tests for the local crates.io build-script execution
//! cache: real Cargo builds with a real crates.io registry dependency (`anyhow`)
//! instrumented in an isolated `CARGO_HOME` to count real build-script
//! executions.

mod support;

#[allow(dead_code)]
mod build_fixture;

use std::path::{Path, PathBuf};

use build_fixture::{
    refused_url, stow_build_in_default_isolation, stow_build_in_with_env, stow_setup_in,
    write_fixture, write_fixture_config,
};

const REMOTE_OFF: &str = "[cache]\nremote = false\n";

fn find_anyhow_build_rs(cargo_home: &Path) -> PathBuf {
    let registry_src = cargo_home.join("registry").join("src");
    for index_entry in std::fs::read_dir(&registry_src).expect("read registry/src") {
        let index_dir = index_entry.expect("index dir entry").path();
        if !index_dir.is_dir() {
            continue;
        }
        for crate_entry in std::fs::read_dir(&index_dir).expect("read index dir") {
            let crate_dir = crate_entry.expect("crate entry").path();
            let Some(name) = crate_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with("anyhow-") {
                let build_rs = crate_dir.join("build.rs");
                assert!(
                    build_rs.is_file(),
                    "expected anyhow build.rs at {}",
                    build_rs.display()
                );
                return build_rs;
            }
        }
    }
    panic!("anyhow crate not unpacked under {}", registry_src.display());
}

/// Instrument the unpacked `anyhow/build.rs` inside the test's isolated
/// `CARGO_HOME` so every real execution appends a line to `counter_file`,
/// writes a probe file into `OUT_DIR`, emits `rerun-if-env-changed` and
/// `rerun-if-changed` directives, and optionally embeds `OUT_DIR` or fails.
fn instrument_anyhow_build_rs(cargo_home: &Path, counter_file: &Path, external_watched: &Path) {
    let build_rs = find_anyhow_build_rs(cargo_home);
    let original = std::fs::read_to_string(&build_rs).expect("read anyhow build.rs");
    let counter_lit = format!("{:?}", counter_file.to_string_lossy().as_ref());
    let watched_lit = format!("{:?}", external_watched.to_string_lossy().as_ref());
    let hook = format!(
        r#"fn main() {{
    {{
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open({counter_lit})
            .expect("open bs counter");
        writeln!(f, "ran").expect("write bs counter");
        println!("cargo:rerun-if-env-changed=STOW_TEST_BS_RERUN_ENV");
        println!("cargo:rerun-if-changed={{}}", {watched_lit});
        let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
        let probe_path = std::path::Path::new(&out_dir).join("stow_bs_probe.txt");
        if std::env::var("BS_TEST_PIN_OUT_DIR").as_deref() == Ok("1") {{
            std::fs::write(&probe_path, format!("pinned={{out_dir}}\n")).expect("write pinned probe");
        }} else {{
            std::fs::write(&probe_path, b"portable\n").expect("write portable probe");
        }}
        if std::env::var("BS_TEST_FAIL").as_deref() == Ok("1") {{
            std::process::exit(42);
        }}
    }}
"#
    );
    let patched = original.replacen("fn main() {", &hook, 1);
    assert_ne!(
        patched, original,
        "failed to patch fn main() in anyhow build.rs"
    );
    std::fs::write(&build_rs, patched).expect("write patched anyhow build.rs");
}

fn execution_count(counter_file: &Path) -> usize {
    match std::fs::read_to_string(counter_file) {
        Ok(text) => text.lines().count(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => panic!("read {}: {error}", counter_file.display()),
    }
}

fn find_probe_file(root: &Path) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|n| n.to_str()) == Some("stow_bs_probe.txt") {
                return Some(path);
            }
        }
    }
    None
}

struct InstrumentedProject {
    dir: support::TempDir,
    cargo_home: support::TempDir,
    cache: support::TempDir,
    counter_file: PathBuf,
    external_watched: PathBuf,
    url: String,
}

impl InstrumentedProject {
    fn new() -> Self {
        let dir = support::tempdir().expect("project dir");
        let cargo_home = support::tempdir().expect("cargo home");
        let cache = support::tempdir().expect("cache dir");
        write_fixture(dir.path(), cargo_home.path(), "anyhow = \"1\"\n");
        write_fixture_config(dir.path(), REMOTE_OFF);
        stow_setup_in(dir.path(), cargo_home.path());
        let counter_file = dir.path().join("bs-exec-count.txt");
        let external_watched = dir.path().join("external-watched.txt");
        std::fs::write(&external_watched, b"v1\n").expect("write watched file");
        instrument_anyhow_build_rs(cargo_home.path(), &counter_file, &external_watched);
        Self {
            dir,
            cargo_home,
            cache,
            counter_file,
            external_watched,
            url: refused_url(),
        }
    }

    fn build_clean(
        &self,
        target_dir: &Path,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> std::process::Output {
        if target_dir.exists() {
            std::fs::remove_dir_all(target_dir).expect("clean target dir");
        }
        std::fs::create_dir_all(target_dir).expect("create target dir");
        let mut full_args = Vec::with_capacity(args.len() + 1);
        full_args.push("build");
        full_args.extend_from_slice(args);
        stow_build_in_with_env(
            self.dir.path(),
            &full_args,
            &self.url,
            &self.url,
            self.cache.path(),
            self.cargo_home.path(),
            target_dir,
            env,
        )
    }

    fn count(&self) -> usize {
        execution_count(&self.counter_file)
    }
}

#[test]
fn crates_io_build_script_cache_hits_and_respects_rerun_invalidations() {
    let project = InstrumentedProject::new();
    let target_a = support::tempdir().expect("target A");
    let target_b = support::tempdir().expect("target B");

    // 1. First build executes real build.rs once and caches OUT_DIR + stdout.
    let first = project.build_clean(target_a.path(), &[], &[("STOW_TEST_BS_RERUN_ENV", "alpha")]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(project.count(), 1);
    let probe_a = find_probe_file(target_a.path()).expect("probe file materialized");
    assert_eq!(
        std::fs::read_to_string(&probe_a).expect("probe 1"),
        "portable\n"
    );

    // 2. Clean build into a different target_dir (portable OUT_DIR) hits without executing build.rs.
    let second = project.build_clean(target_b.path(), &[], &[("STOW_TEST_BS_RERUN_ENV", "alpha")]);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(project.count(), 1, "portable clean build must hit cache");
    let probe_b = find_probe_file(target_b.path()).expect("probe file restored");
    assert_eq!(
        std::fs::read_to_string(&probe_b).expect("probe 2"),
        "portable\n"
    );

    // 3. Changing `rerun-if-env-changed` invalidates cache.
    let third = project.build_clean(target_b.path(), &[], &[("STOW_TEST_BS_RERUN_ENV", "beta")]);
    assert!(
        third.status.success(),
        "{}",
        String::from_utf8_lossy(&third.stderr)
    );
    assert_eq!(
        project.count(),
        2,
        "rerun-if-env-changed must invalidate cache"
    );

    // 4. Modifying external `rerun-if-changed` file invalidates cache.
    std::fs::write(&project.external_watched, b"v2-modified\n").expect("update watched file");
    let fourth = project.build_clean(target_b.path(), &[], &[("STOW_TEST_BS_RERUN_ENV", "beta")]);
    assert!(
        fourth.status.success(),
        "{}",
        String::from_utf8_lossy(&fourth.stderr)
    );
    assert_eq!(
        project.count(),
        3,
        "external rerun-if-changed must invalidate cache"
    );

    // 5. `--no-local-crates-io-cache` bypasses the build-script cache completely.
    let disabled = project.build_clean(
        target_b.path(),
        &["--no-local-crates-io-cache"],
        &[("STOW_TEST_BS_RERUN_ENV", "beta")],
    );
    assert!(
        disabled.status.success(),
        "{}",
        String::from_utf8_lossy(&disabled.stderr)
    );
    assert_eq!(
        project.count(),
        4,
        "local_crates_io=false must bypass cache"
    );
}

#[test]
fn crates_io_build_script_cache_handles_out_dir_pinning_and_nonzero_exit() {
    let project = InstrumentedProject::new();
    let target_a = support::tempdir().expect("target A");
    let target_b = support::tempdir().expect("target B");
    let pinned_env = &[
        ("STOW_TEST_BS_RERUN_ENV", "beta"),
        ("BS_TEST_PIN_OUT_DIR", "1"),
    ];

    // 1. Fill OUT_DIR-pinned entry on target_a.
    let fill = project.build_clean(target_a.path(), &[], pinned_env);
    assert!(
        fill.status.success(),
        "{}",
        String::from_utf8_lossy(&fill.stderr)
    );
    assert_eq!(project.count(), 1);

    // 2. Clean rebuild on SAME target_a (identical OUT_DIR) MUST HIT.
    let same = project.build_clean(target_a.path(), &[], pinned_env);
    assert!(
        same.status.success(),
        "{}",
        String::from_utf8_lossy(&same.stderr)
    );
    assert_eq!(
        project.count(),
        1,
        "OUT_DIR-pinned entry must hit same OUT_DIR"
    );

    // 3. Clean build on DIFFERENT target_b (different OUT_DIR) MUST MISS safely.
    let other = project.build_clean(target_b.path(), &[], pinned_env);
    assert!(
        other.status.success(),
        "{}",
        String::from_utf8_lossy(&other.stderr)
    );
    assert_eq!(
        project.count(),
        2,
        "OUT_DIR-pinned entry must miss different OUT_DIR"
    );

    // 4. Non-zero exit is never cached.
    let fail_env = &[("STOW_TEST_BS_RERUN_ENV", "beta"), ("BS_TEST_FAIL", "1")];
    for expected in [3, 4] {
        let failed = project.build_clean(target_b.path(), &[], fail_env);
        assert!(
            !failed.status.success(),
            "failing build script must fail build"
        );
        assert_eq!(
            project.count(),
            expected,
            "non-zero exit must never be cached"
        );
    }
}

#[test]
fn wrapped_build_script_works_under_default_protect_isolation() {
    let dir = support::tempdir().expect("project dir");
    let cargo_home = support::tempdir().expect("cargo home");
    let cache = support::tempdir().expect("cache dir");
    let target_a = support::tempdir().expect("target A");
    let target_b = support::tempdir().expect("target B");

    write_fixture(dir.path(), cargo_home.path(), "anyhow = \"1\"\n");
    write_fixture_config(dir.path(), REMOTE_OFF);
    stow_setup_in(dir.path(), cargo_home.path());
    let url = refused_url();

    let first = stow_build_in_default_isolation(
        dir.path(),
        &["build"],
        &url,
        &url,
        cache.path(),
        cargo_home.path(),
        target_a.path(),
        &[],
    );
    assert!(
        first.status.success(),
        "first protect-isolated build failed:\n{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let second = stow_build_in_default_isolation(
        dir.path(),
        &["build"],
        &url,
        &url,
        cache.path(),
        cargo_home.path(),
        target_b.path(),
        &[],
    );
    assert!(
        second.status.success(),
        "second protect-isolated clean build failed:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );
}
