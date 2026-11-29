//! Compile through the sandboxed C wrapper and pause while the host test
//! checks the stow driver's SQLite lock.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn checkpoint(dir: &Path, step: usize) {
    std::fs::write(dir.join(format!("cc-lock-{step}.ready")), b"")
        .expect("announce the C build checkpoint");
    let release = dir.join(format!("cc-lock-{step}.release"));
    let deadline = Instant::now() + Duration::from_secs(60);
    while !release.try_exists().expect("read C build release") {
        assert!(
            Instant::now() < deadline,
            "C build checkpoint {step} was not released"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn main() {
    let checkpoints =
        PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").expect("CARGO_TARGET_DIR"));
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let target = std::env::var("TARGET").expect("TARGET");
    let cc_key = format!("CC_{}", target.replace(['-', '.'], "_"));
    let cc = std::env::var(&cc_key).unwrap_or_else(|_| panic!("{cc_key} is not set"));

    checkpoint(&checkpoints, 0);
    // Two sources, one compiled twice: whatever each invocation decides
    // — a miss that compiles, a hit that serves — the wrapper process
    // must leave the driver's locks alone.
    for (name, body) in [
        ("a", "int a(void) { return 1; }\n"),
        ("b", "int b(void) { return 2; }\n"),
    ] {
        std::fs::write(out.join(format!("{name}.c")), body).expect("write C source");
    }
    for (index, name) in ["a", "b", "a"].into_iter().enumerate() {
        let status = Command::new(&cc)
            .current_dir(&out)
            .args(["-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
            .status()
            .expect("run the CC shim");
        assert!(status.success(), "the CC shim failed to compile {name}.c");
        assert!(out.join(format!("{name}.o")).is_file(), "no {name}.o");
        checkpoint(&checkpoints, index + 1);
    }
}
