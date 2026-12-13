//! End-to-end integration tests for the local crates.io build-script execution
//! cache: real Cargo builds with a real crates.io registry dependency (`anyhow`)
//! instrumented inside an isolated `CARGO_HOME`.
//!
//! Because eligible crates.io build scripts execute inside a confined `heel`
//! sandbox on cache misses (`stow#1881`), the instrumentation stays strictly
//! pure (writing only inside `OUT_DIR` + `stdout`/`stderr`) when testing cache
//! hits, and deliberately reads an untracked file outside `manifest_dir` in the
//! confinement-bypass regression test.

mod support;

#[allow(dead_code)]
mod build_fixture;

use std::path::{Path, PathBuf};

use build_fixture::{
    refused_url, stow_build_in_default_isolation, stow_setup_in, write_fixture,
    write_fixture_config,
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
/// `CARGO_HOME` so every real execution emits a fresh unique nonce into
/// `OUT_DIR/stow_bs_probe.txt` and `stderr`, emits `rerun-if-env-changed` and
/// `rerun-if-changed` directives, and optionally embeds `OUT_DIR`, reads an
/// untracked external file, or fails.
fn instrument_anyhow_build_rs(cargo_home: &Path, external_watched: &Path) {
    let build_rs = find_anyhow_build_rs(cargo_home);
    let original = std::fs::read_to_string(&build_rs).expect("read anyhow build.rs");
    let watched_lit = format!("{:?}", external_watched.to_string_lossy().as_ref());
    let hook = format!(
        r#"fn main() {{
    {{
        let nonce = format!(
            "{{}}-{{}}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        eprintln!("stow-bs-stderr-nonce={{nonce}}");
        println!("cargo:rerun-if-env-changed=STOW_TEST_BS_RERUN_ENV");
        println!("cargo:rerun-if-changed={{}}", {watched_lit});
        let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
        let probe_path = std::path::Path::new(&out_dir).join("stow_bs_probe.txt");
        if let Ok(untracked_path) = std::env::var("BS_TEST_READ_UNTRACKED") {{
            let contents = std::fs::read_to_string(&untracked_path)
                .expect("read untracked external file");
            std::fs::write(&probe_path, format!("nonce={{nonce}}\nuntracked={{contents}}"))
                .expect("write untracked probe");
        }} else if std::env::var("BS_TEST_PIN_OUT_DIR").as_deref() == Ok("1") {{
            std::fs::write(&probe_path, format!("nonce={{nonce}}\npinned={{out_dir}}\n"))
                .expect("write pinned probe");
        }} else {{
            std::fs::write(&probe_path, format!("nonce={{nonce}}\nmode=portable\n"))
                .expect("write portable probe");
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

fn read_probe_nonce(target_dir: &Path) -> (String, String, PathBuf) {
    let probe = find_probe_file(target_dir).expect("probe file materialized");
    let text = std::fs::read_to_string(&probe).expect("read probe file");
    let nonce = text
        .lines()
        .find_map(|line| line.strip_prefix("nonce="))
        .expect("probe file must contain nonce=")
        .to_owned();
    (nonce, text, probe)
}

struct InstrumentedProject {
    dir: support::TempDir,
    cargo_home: support::TempDir,
    cache: support::TempDir,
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
        let external_watched = dir.path().join("external-watched.txt");
        std::fs::write(&external_watched, b"v1\n").expect("write watched file");
        instrument_anyhow_build_rs(cargo_home.path(), &external_watched);
        Self {
            dir,
            cargo_home,
            cache,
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
        let mut full_env: Vec<(&str, &str)> = Vec::with_capacity(env.len() + 1);
        if !env.iter().any(|(k, _)| k.eq_ignore_ascii_case("RUST_LOG")) {
            full_env.push((
                "RUST_LOG",
                "stow_cli::build_script_cache=debug,stow_cli::daemon::client=debug",
            ));
        }
        full_env.extend_from_slice(env);
        // Only denial-tracking platforms cache script executions. Elsewhere
        // exercise passthrough with the fixture's BS_TEST_* environment.
        let build = if cfg!(any(target_os = "linux", target_os = "macos")) {
            stow_build_in_default_isolation
        } else {
            build_fixture::stow_build_in_with_env
        };
        build(
            self.dir.path(),
            &full_args,
            &self.url,
            &self.url,
            self.cache.path(),
            self.cargo_home.path(),
            target_dir,
            &full_env,
        )
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn isolation_off_neither_replays_nor_publishes_build_script_executions() {
    let project = InstrumentedProject::new();
    let target = support::tempdir().expect("target");
    let run = |args: &[&str]| {
        let output = project.build_clean(target.path(), args, &[]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        read_probe_nonce(target.path()).0
    };
    let first = run(&["--isolation", "off"]);
    assert!(
        !project
            .cache
            .path()
            .join("local-crates-io/build-scripts")
            .exists()
    );
    let confined = run(&[]);
    assert_ne!(confined, first);
    write_fixture_config(
        project.dir.path(),
        "[cache]\nremote = false\n[isolation]\nlevel = \"off\"\n",
    );
    assert_ne!(run(&[]), confined);
    assert_eq!(run(&["--isolation", "protect"]), confined);
}

#[test]
fn crates_io_build_script_cache_hits_replays_stderr_and_respects_rerun_invalidations() {
    let project = InstrumentedProject::new();
    let target_a = support::tempdir().expect("target A");
    let target_b = support::tempdir().expect("target B");

    // 1. First build executes real build.rs once inside confinement and caches OUT_DIR + stdout + stderr.
    let first = project.build_clean(
        target_a.path(),
        &["-vv"],
        &[("STOW_TEST_BS_RERUN_ENV", "alpha")],
    );
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let (nonce_1, text_1, probe_a) = read_probe_nonce(target_a.path());
    assert!(text_1.contains("mode=portable\n"));
    let first_mtime = std::fs::metadata(&probe_a)
        .expect("stat probe 1")
        .modified()
        .expect("mtime 1");
    let stderr_1 = String::from_utf8_lossy(&first.stderr);
    assert!(
        stderr_1.contains(&format!("stow-bs-stderr-nonce={nonce_1}")),
        "first build must emit stderr marker:\n{stderr_1}"
    );

    // Pause briefly so a freshly stamped mtime is strictly newer than the first build.
    std::thread::sleep(std::time::Duration::from_millis(25));

    // 2. Clean build into a different target_dir (portable OUT_DIR) hits without executing build.rs
    // on platforms with confinement denial tracking, replays stderr verbatim, and stamps fresh mtime.
    let second = project.build_clean(
        target_b.path(),
        &["-vv"],
        &[("STOW_TEST_BS_RERUN_ENV", "alpha")],
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let (nonce_2, text_2, probe_b) = read_probe_nonce(target_b.path());
    assert!(text_2.contains("mode=portable\n"));
    let second_mtime = std::fs::metadata(&probe_b)
        .expect("stat probe 2")
        .modified()
        .expect("mtime 2");
    assert!(
        second_mtime >= first_mtime,
        "restored OUT_DIR file must carry a fresh mtime"
    );

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let stderr_2 = String::from_utf8_lossy(&second.stderr);
        assert_eq!(
            nonce_2, nonce_1,
            "portable clean build must hit cache and reuse cached OUT_DIR without re-executing build.rs\n--- first stderr ---\n{stderr_1}\n--- second stderr ---\n{stderr_2}"
        );
        assert!(
            stderr_2.contains(&format!("stow-bs-stderr-nonce={nonce_1}")),
            "cached build-script hit must replay captured stderr verbatim:\n{stderr_2}"
        );
    }

    // 3. Changing `rerun-if-env-changed` invalidates cache.
    let third = project.build_clean(target_b.path(), &[], &[("STOW_TEST_BS_RERUN_ENV", "beta")]);
    assert!(
        third.status.success(),
        "{}",
        String::from_utf8_lossy(&third.stderr)
    );
    let (nonce_3, _, _) = read_probe_nonce(target_b.path());
    assert_ne!(
        nonce_3, nonce_2,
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
    let (nonce_4, _, _) = read_probe_nonce(target_b.path());
    assert_ne!(
        nonce_4, nonce_3,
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
    let (nonce_5, _, _) = read_probe_nonce(target_b.path());
    assert_ne!(nonce_5, nonce_4, "local_crates_io=false must bypass cache");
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
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "linux")),
        allow(unused_variables)
    )]
    let (nonce_1, _, _) = read_probe_nonce(target_a.path());

    // 2. Clean rebuild on SAME target_a (identical OUT_DIR) hits on confinement-capable hosts.
    let same = project.build_clean(target_a.path(), &[], pinned_env);
    assert!(
        same.status.success(),
        "{}",
        String::from_utf8_lossy(&same.stderr)
    );
    let (nonce_2, _, _) = read_probe_nonce(target_a.path());
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    assert_eq!(
        nonce_2,
        nonce_1,
        "OUT_DIR-pinned entry must hit same OUT_DIR\n--- fill stderr ---\n{}\n--- same stderr ---\n{}",
        String::from_utf8_lossy(&fill.stderr),
        String::from_utf8_lossy(&same.stderr),
    );

    // 3. Clean build on DIFFERENT target_b (different OUT_DIR) MUST MISS safely.
    let other = project.build_clean(target_b.path(), &[], pinned_env);
    assert!(
        other.status.success(),
        "{}",
        String::from_utf8_lossy(&other.stderr)
    );
    let (nonce_3, _, _) = read_probe_nonce(target_b.path());
    assert_ne!(
        nonce_3, nonce_2,
        "OUT_DIR-pinned entry must miss different OUT_DIR"
    );

    // 4. Non-zero exit is never cached.
    let fail_env = &[("STOW_TEST_BS_RERUN_ENV", "beta"), ("BS_TEST_FAIL", "1")];
    let mut prev_nonce = nonce_3;
    for _ in 0..2 {
        let failed = project.build_clean(target_b.path(), &[], fail_env);
        assert!(
            !failed.status.success(),
            "failing build script must fail build"
        );
        let (nonce, _, _) = read_probe_nonce(target_b.path());
        assert_ne!(nonce, prev_nonce, "non-zero exit must never be cached");
        prev_nonce = nonce;
    }
}

#[test]
fn untracked_external_file_read_falls_back_to_uncached_passthrough() {
    let project = InstrumentedProject::new();
    let target_a = support::tempdir().expect("target A");
    let target_b = support::tempdir().expect("target B");
    let untracked = project.dir.path().join("untracked-input.txt");
    std::fs::write(&untracked, b"secret-v1\n").expect("write untracked v1");
    let untracked_str = untracked.to_string_lossy().into_owned();
    let env = &[
        ("STOW_TEST_BS_RERUN_ENV", "alpha"),
        ("BS_TEST_READ_UNTRACKED", untracked_str.as_str()),
    ];

    // 1. First build reads untracked external file -> heel denies inside confinement,
    // daemon cleans OUT_DIR and returns Passthrough -> wrapper succeeds cleanly without caching!
    let first = project.build_clean(target_a.path(), &[], env);
    let first_stderr = String::from_utf8_lossy(&first.stderr);
    assert!(
        first.status.success(),
        "untracked external read must succeed via uncached passthrough:\n{first_stderr}"
    );
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    assert!(
        first_stderr.contains(
            "confined crates.io build-script execution fell back to uncached passthrough"
        ),
        "expected confinement fallback diagnostic on stderr:\n{first_stderr}"
    );
    let (nonce_1, text_1, _) = read_probe_nonce(target_a.path());
    assert!(
        text_1.contains("untracked=secret-v1\n"),
        "expected untracked v1 content, got:\n{text_1}"
    );

    // 2. Edit the untracked external file (no rerun-if-changed emitted) and clean-build again:
    // because the previous run was NOT cached, the edit reflects immediately!
    std::fs::write(&untracked, b"secret-v2\n").expect("write untracked v2");
    let second = project.build_clean(target_b.path(), &[], env);
    assert!(
        second.status.success(),
        "second build after editing untracked file failed:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let (nonce_2, text_2, _) = read_probe_nonce(target_b.path());
    assert_ne!(
        nonce_2, nonce_1,
        "untracked external file read must never be cached"
    );
    assert!(
        text_2.contains("untracked=secret-v2\n"),
        "edited untracked external file must reflect immediately, got:\n{text_2}"
    );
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
        "second protect-isolated build failed:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );
}
