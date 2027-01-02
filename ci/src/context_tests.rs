//! stow#588 stage 4: the dependency-context machinery end to end,
//! offline — a `local-registry` directory stands in for crates.io (the
//! `resolver/tests/offline.rs` harness shape), the wrapper package is
//! the real `write_wrapper_archive` output, and the verification is the
//! real `cargo <phase> --unit-graph` + `verify_dependency_context`
//! chain.
//!
//! The toolchain pin is the test binary's own rustc release:
/// `RUSTUP_TOOLCHAIN=<release>` resolves it through the real rustup
/// home the sandbox already grants.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use stow_types::api::{BuildTaskPayload, EnqueueRequest};
use stow_types::identity::WireRustcVersion;
use tempfile::TempDir;

use crate::task::{
    self, BuildWorkspace, CargoSubcommand, PhaseRun, PhaseSetup, phase_sandbox, run_sandboxed_phase,
};

/// One fixture crate in the local registry. `deps` are normal
/// dependencies, `build_deps` `[build-dependencies]` entries — both as
/// `(name, req, features)`.
struct Fixture {
    name: &'static str,
    version: &'static str,
    deps: Vec<(&'static str, &'static str, &'static [&'static str])>,
    build_deps: Vec<(&'static str, &'static str, &'static [&'static str])>,
    features: &'static [(&'static str, &'static [&'static str])],
    proc_macro: bool,
}

/// The environment a unit-graph query runs in under a test's own cargo
/// home, not the developer's.
fn cargo_home_env(cargo_home: &Path) -> stow_cli::SessionEnv {
    stow_cli::SessionEnv::of_this_process()
        .expect("the test process's environment")
        .with_var("CARGO_HOME", cargo_home)
}

fn toml_document(value: &Value) -> String {
    toml::to_string(value).expect("fixture toml")
}

/// Pack `fixture` into `{reg}/{name}-{version}.crate` and append its
/// sparse-index line — the same shape `resolver/tests/offline.rs`
/// publishes.
fn publish(reg: &Path, fixture: &Fixture) -> String {
    publish_targeted(reg, fixture, &[])
}

/// `publish` plus `[target.'<platform>'.dependencies]` entries —
/// `(platform, name, req, features)`: the manifest gains one
/// `[target.'platform'.dependencies]` table per platform and the index
/// line carries `"target": platform` — the shape cargo's unit graph
/// filters per target and the resolver must match (stow#588).
fn publish_targeted(
    reg: &Path,
    fixture: &Fixture,
    target_deps: &[(
        &'static str,
        &'static str,
        &'static str,
        &'static [&'static str],
    )],
) -> String {
    publish_manifest(reg, fixture, &fixture_manifest(fixture, target_deps))
}

/// The manifest `publish_targeted` writes for `fixture` — separate so a
/// test can adjust the package table (say, `build = false`) before
/// publishing.
fn fixture_manifest(
    fixture: &Fixture,
    target_deps: &[(
        &'static str,
        &'static str,
        &'static str,
        &'static [&'static str],
    )],
) -> Value {
    let features: serde_json::Map<String, Value> = fixture
        .features
        .iter()
        .map(|(name, members)| ((*name).to_owned(), json!(members)))
        .collect();
    let dep_spec = |(name, req, feats): &(&'static str, &'static str, &'static [&'static str])| {
        (
            (*name).to_owned(),
            json!({ "version": req, "features": feats }),
        )
    };
    let mut manifest = json!({
        "package": { "name": fixture.name, "version": fixture.version, "edition": "2021" },
        "features": features,
        "dependencies": fixture.deps.iter().map(dep_spec).collect::<serde_json::Map<_,_>>(),
    });
    if !fixture.build_deps.is_empty() {
        manifest["build-dependencies"] = json!(
            fixture
                .build_deps
                .iter()
                .map(dep_spec)
                .collect::<serde_json::Map<_, _>>()
        );
    }
    for (platform, name, req, feats) in target_deps {
        manifest["target"][platform]["dependencies"][name] =
            json!({ "version": req, "features": feats });
    }
    if fixture.proc_macro {
        manifest["lib"] = json!({ "proc-macro": true });
    }
    manifest
}

/// Pack `manifest` into the fixture's `.crate` and append its sparse-index
/// line. The tarball ships a build script only when the manifest compiles
/// one: `build = false` keeps declared `[build-dependencies]` resolved
/// into the lockfile but never built — the `derive_more-impl 2.1.1`
/// shape (stow#726).
fn publish_manifest(reg: &Path, fixture: &Fixture, manifest: &Value) -> String {
    let mut lib = String::new();
    if fixture.proc_macro {
        lib.push_str("extern crate proc_macro;\n");
    }
    publish_manifest_source(reg, fixture, manifest, &lib)
}

fn publish_manifest_source(reg: &Path, fixture: &Fixture, manifest: &Value, lib: &str) -> String {
    publish_archive(reg, fixture, manifest, lib, None, "fn main() {}")
}

fn publish_archive(
    reg: &Path,
    fixture: &Fixture,
    manifest: &Value,
    lib: &str,
    lock: Option<&str>,
    script: &str,
) -> String {
    let build_script = manifest["package"]["build"].as_str().or_else(|| {
        (!fixture.build_deps.is_empty() && manifest["package"]["build"] != json!(false))
            .then_some("build.rs")
    });
    let cksum = write_crate_tarball(
        reg,
        fixture,
        manifest,
        lib,
        build_script.map(|path| (path, script)),
        lock,
    );

    // The index line's deps are the manifest's own tables, so the two
    // can never disagree: a bare version is the caret requirement cargo
    // reads it as, a requirement that opens with an operator or `*`
    // (`<0.8.40`, `>=0.7, <0.9`) is already spelled out.
    let index_dep = |name: &str, spec: &Value, target: &Value, kind: &str| {
        let version = spec["version"].as_str().expect("dep version");
        let req = if version.starts_with(|c: char| c.is_ascii_digit()) {
            format!("^{version}")
        } else {
            version.to_owned()
        };
        json!({
            "name": name,
            "req": req,
            "features": spec["features"],
            "optional": false,
            "default_features": true,
            "target": target,
            "kind": kind,
        })
    };
    let table_deps = |table: &str, kind: &str| {
        manifest[table]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, spec)| index_dep(name, spec, &Value::Null, kind))
            .collect::<Vec<_>>()
    };
    let deps = table_deps("dependencies", "normal")
        .into_iter()
        .chain(table_deps("build-dependencies", "build"))
        .chain(
            manifest["target"]
                .as_object()
                .into_iter()
                .flatten()
                .flat_map(|(platform, targets)| {
                    targets["dependencies"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(name, spec)| index_dep(name, spec, &json!(platform), "normal"))
                        .collect::<Vec<_>>()
                }),
        )
        .collect::<Vec<_>>();
    let mut line = serde_json::to_string(&json!({
        "name": fixture.name,
        "vers": fixture.version,
        "deps": deps,
        "cksum": cksum,
        "features": manifest["features"],
        "yanked": false,
    }))
    .expect("index line");
    line.push('\n');
    let lower = fixture.name.to_lowercase();
    let entry = match lower.len() {
        1 => reg.join("index/1").join(&lower),
        2 => reg.join("index/2").join(&lower),
        3 => reg.join("index/3").join(&lower[..1]).join(&lower),
        _ => reg
            .join("index")
            .join(&lower[..2])
            .join(&lower[2..4])
            .join(&lower),
    };
    std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
    let mut index = std::fs::read_to_string(&entry).unwrap_or_default();
    index.push_str(&line);
    std::fs::write(&entry, index).expect("write index line");
    cksum
}

/// Write `<name>-<version>.crate` under `reg` with the given manifest and
/// lib source, returning its sha256 hex (the index line's `cksum`).
/// `build_script` appends the `build.rs` cargo needs to compile the
/// manifest's build-dependencies — a crate whose manifest sets
/// `build = false` ships none.
fn write_crate_tarball(
    reg: &Path,
    fixture: &Fixture,
    manifest: &Value,
    lib: &str,
    build_script: Option<(&str, &str)>,
    lock: Option<&str>,
) -> String {
    let tarball = reg.join(format!("{}-{}.crate", fixture.name, fixture.version));
    let file = std::fs::File::create(&tarball).expect("create crate tarball");
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
        file,
        flate2::Compression::fast(),
    ));
    let mut append = |path: String, contents: String| {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(u64::try_from(contents.len()).unwrap());
        header.set_cksum();
        tar.append_data(&mut header, path, contents.as_bytes())
            .expect("append tarball entry");
    };
    append(
        format!("{}-{}/Cargo.toml", fixture.name, fixture.version),
        toml_document(manifest),
    );
    append(
        format!("{}-{}/src/lib.rs", fixture.name, fixture.version),
        lib.to_owned(),
    );
    if let Some(lock) = lock {
        append(
            format!("{}-{}/Cargo.lock", fixture.name, fixture.version),
            lock.to_owned(),
        );
    }
    if let Some((script_path, script)) = build_script {
        append(
            format!("{}-{}/{script_path}", fixture.name, fixture.version),
            script.to_owned(),
        );
    }
    tar.into_inner().unwrap().finish().expect("finish tarball");
    hex::encode(Sha256::digest(std::fs::read(&tarball).unwrap()))
}

/// The rustc release this test binary's toolchain reports —
/// `RUSTUP_TOOLCHAIN=<release>` resolves it through the real rustup
/// home, so no `RUSTUP_HOME` override is needed anywhere (the sandbox
/// grants the real home; a symlinked stand-in reads its own toolchain
/// tree through a path landlock never granted).
fn pinned_rustc_version() -> &'static WireRustcVersion {
    static PINNED: OnceLock<WireRustcVersion> = OnceLock::new();
    PINNED.get_or_init(|| {
        let verbose = String::from_utf8(
            std::process::Command::new("rustc")
                .arg("-vV")
                .output()
                .expect("rustc -vV")
                .stdout,
        )
        .expect("rustc -vV is utf8");
        let release = verbose
            .lines()
            .find_map(|line| line.strip_prefix("release: "))
            .map(str::trim)
            .expect("rustc -vV reports a release");
        WireRustcVersion::parse(release).expect("release is a wire version")
    })
}
/// A cargo home serving as the whole toolchain home: `config.toml`
/// replaces crates.io with the local registry AT `<home>/registry` —
/// the same directory the phase sandbox grants read-only as the
/// registry sources tree, so the sandboxed phases read the fixtures
/// through a path the grant set already covers.
fn registry_home() -> (TempDir, PathBuf) {
    let home = tempfile::tempdir().expect("cargo home");
    let reg = home.path().join("registry");
    std::fs::create_dir_all(&reg).unwrap();
    std::fs::write(
        home.path().join("config.toml"),
        toml_document(&json!({
            "source": {
                "crates-io": { "replace-with": "local" },
                "local": { "local-registry": reg },
            },
        })),
    )
    .expect("write cargo home config");
    (home, reg)
}

/// The rustup name of the toolchain running this test binary —
/// `RUSTUP_TOOLCHAIN` when the cargo proxy set it (`cargo +stable
/// test`), else `rustup show active-toolchain`'s answer. The resolver
/// is asked for this toolchain *by name*; `pinned_rustc_version` is the
/// release that toolchain's rustc reports, so the probe's
/// release-equals-pin check still holds when the name is a channel —
/// CI runs only `stable`, where no toolchain literally named `1.99.0`
/// exists.
fn active_toolchain() -> &'static str {
    static ACTIVE: OnceLock<String> = OnceLock::new();
    ACTIVE.get_or_init(|| {
        if let Ok(name) = std::env::var("RUSTUP_TOOLCHAIN") {
            return name;
        }
        String::from_utf8(
            std::process::Command::new("rustup")
                .args(["show", "active-toolchain"])
                .output()
                .expect("rustup show active-toolchain")
                .stdout,
        )
        .expect("active-toolchain is utf8")
        .split_whitespace()
        .next()
        .expect("rustup reports a toolchain name")
        .to_owned()
    })
}

/// `Resolver` over the local registry, rustc pinned to the test
/// toolchain's release, probed under [`active_toolchain`]'s rustup
/// name. `stow-rustc-shim` is a `stow-resolver` binary — a test in
/// this package gets no `CARGO_BIN_EXE_` for it, so build it once.
/// `Resolver` over the same cargo home `fetch` and the sandbox use —
/// its `local-registry` source names the registry under the home, the
/// only registry path the phase grants cover.
fn resolver_at(cargo_home: &Path) -> stow_resolver::Resolver {
    stow_resolver::Resolver::with_cargo_home_and_toolchain(
        cargo_home.to_path_buf(),
        active_toolchain(),
        pinned_rustc_version(),
        context_tools().shim.clone(),
    )
    .expect("resolver")
}

/// `context_tests`' own cargo target dir. These tests run the binaries
/// they build, and a `cargo build` that relinks the shared
/// `target/debug` copies unlinks the path out from under a test binary
/// executing it concurrently — under nextest that left a running
/// `stow-cli` whose `current_exe` read `stow-cli (deleted)`, and its
/// drain re-exec failed ENOENT (stow#588). Keep the executable paths
/// private. Cargo can share intermediate artifacts with the suite.
/// `once_per_run` covers the sibling-process half of the same hazard.
fn context_target_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate dir has a parent")
        .join("target/context-tests")
}

fn workspace_layout() -> cargo_metadata::Metadata {
    cargo_metadata::MetadataCommand::new()
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .no_deps()
        .exec()
        .expect("read workspace build and target directories")
}

/// Run `build` at most once per test run.
///
/// The tools' `OnceLock` is per process, and
/// under nextest every test is a process, so each one re-ran its
/// `cargo build` into this directory. Cargo re-uplifts a root unit
/// into `debug/` on every build, a fresh one included, and on macOS
/// the uplift is a copy that removes and recreates the destination —
/// a sibling's build unlinked the binary another test was executing
/// (stow#683). The run is identified by nextest's `NEXTEST_RUN_ID`:
/// the first process to take the lock builds and stamps the id, and a
/// sibling that reads it back returns without building. A process
/// with no run id (plain `cargo test`, one process per test binary) is
/// its own run and is already covered by the caller's `OnceLock`.
fn once_per_run(dir: &Path, stamp: &str, run_id: Option<&str>, build: impl FnOnce()) {
    std::fs::create_dir_all(dir)
        .unwrap_or_else(|error| panic!("create {}: {error}", dir.display()));
    let lock_path = dir.join(format!("{stamp}.lock"));
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap_or_else(|error| panic!("open {}: {error}", lock_path.display()));
    lock.lock()
        .unwrap_or_else(|error| panic!("lock {}: {error}", lock_path.display()));

    let Some(id) = run_id else {
        build();
        return;
    };
    let stamp_path = dir.join(format!("{stamp}.run"));
    let ran = match std::fs::read_to_string(&stamp_path) {
        Ok(ran) => Some(ran),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("read {}: {error}", stamp_path.display()),
    };
    if ran.as_deref() == Some(id) {
        return;
    }
    build();
    // The stamp lands only after `build` returned: a panicking build
    // records nothing, so the next sibling in the run builds again.
    std::fs::write(&stamp_path, id)
        .unwrap_or_else(|error| panic!("write {}: {error}", stamp_path.display()));
}

/// The run id nextest stamps on every test process of one run —
/// absent under plain `cargo test`.
fn test_run_id() -> Option<String> {
    std::env::var("NEXTEST_RUN_ID").ok()
}

/// The binaries must have their real argv[0] for wrapper dispatch. Build
/// just these targets together so Cargo resolves their shared dependencies
/// once. The profile override applies only to the tools, never the fixtures.
struct ContextTools {
    runtime: PathBuf,
    capture: PathBuf,
    shim: PathBuf,
}

fn context_tools() -> &'static ContextTools {
    static TOOLS: OnceLock<ContextTools> = OnceLock::new();
    TOOLS.get_or_init(|| {
        let dir = context_target_dir();
        let shim = "stow-rustc-shim";
        let runtime = "stow-cli";
        let capture = "stow-build";
        once_per_run(&dir, "tools", test_run_id().as_deref(), || {
            // Resolve the build directory before changing the target directory.
            // Cargo defaults the former to the latter when it isn't configured.
            let layout = workspace_layout();
            assert_ne!(layout.target_directory.as_std_path(), dir);
            let build = layout
                .build_directory
                .expect("cargo metadata omitted build_directory");
            let status = std::process::Command::new("cargo")
                .args(["build", "--config=profile.dev.debug=0"])
                .args(["-p", "stow-resolver", "--bin", shim])
                .args(["-p", runtime, "--bin", runtime])
                .args(["-p", capture, "--bin", capture])
                .current_dir(layout.workspace_root)
                .env("CARGO_TARGET_DIR", &dir)
                .env("CARGO_BUILD_BUILD_DIR", build)
                .status()
                .expect("build context test tools");
            assert!(status.success(), "cargo build context test tools failed");
        });
        let binary = |name: &str| dir.join(format!("debug/{name}{}", std::env::consts::EXE_SUFFIX));
        ContextTools {
            runtime: binary(runtime),
            capture: binary(capture),
            shim: binary(shim),
        }
    })
}

pub fn build_binaries() -> (PathBuf, PathBuf) {
    let tools = context_tools();
    (tools.runtime.clone(), tools.capture.clone())
}

/// The harness must never rebuild or replace a binary another test may
/// be executing: every binary `context_tests` builds lands in its own
/// cargo target dir, so the shared `target/debug` set nextest runs is
/// untouched (stow#588 — a relink mid-suite unlinked `stow-cli` out
/// from under a concurrent test and its drain re-exec failed ENOENT).
#[test]
fn context_builds_leave_the_shared_debug_binaries_untouched() {
    let shared_dir = workspace_layout().target_directory.join("debug");
    let exe = std::env::consts::EXE_SUFFIX;
    let shared: Vec<(PathBuf, std::time::SystemTime, u64)> =
        ["stow-cli", "stow-build", "stow-rustc-shim"]
            .iter()
            .filter_map(|name| {
                let path = shared_dir.join(format!("{name}{exe}")).into_std_path_buf();
                std::fs::metadata(&path)
                    .ok()
                    .map(|meta| (path, meta.modified().expect("mtime"), meta.len()))
            })
            .collect();

    let (runtime, capture) = build_binaries();
    let shim = context_tools().shim.clone();
    for built in [&runtime, &capture, &shim] {
        assert!(
            built.starts_with(context_target_dir().join("debug")),
            "context_tests binaries come from its own target dir"
        );
    }

    for (path, mtime, len) in &shared {
        let meta = std::fs::metadata(path).expect("shared binary still present");
        assert_eq!(
            (meta.modified().expect("mtime"), meta.len()),
            (*mtime, *len),
            "context_tests' builds replaced {}",
            path.display()
        );
    }
}

/// Two calls under one run id share the stamp: the second sees the
/// `.run` file the first wrote and never calls `build`.
#[test]
fn a_run_builds_once() {
    let dir = tempfile::tempdir().expect("temp dir");
    let builds = std::cell::Cell::new(0_u32);
    once_per_run(dir.path(), "stamp", Some("run-a"), || {
        builds.set(builds.get() + 1);
    });
    once_per_run(dir.path(), "stamp", Some("run-a"), || {
        builds.set(builds.get() + 1);
    });
    assert_eq!(builds.get(), 1);
}

/// A new run id builds again — nextest assigns it per run — and a
/// repeat of the new id does not: the stamp tracks the run, not the
/// call.
#[test]
fn a_new_run_builds_again() {
    let dir = tempfile::tempdir().expect("temp dir");
    let builds = std::cell::Cell::new(0_u32);
    once_per_run(dir.path(), "stamp", Some("run-a"), || {
        builds.set(builds.get() + 1);
    });
    once_per_run(dir.path(), "stamp", Some("run-b"), || {
        builds.set(builds.get() + 1);
    });
    once_per_run(dir.path(), "stamp", Some("run-b"), || {
        builds.set(builds.get() + 1);
    });
    assert_eq!(builds.get(), 2);
}

/// Plain `cargo test` carries no `NEXTEST_RUN_ID`: every call builds —
/// the process is its own run and the caller's `OnceLock` is the gate —
/// and nothing is stamped.
#[test]
fn a_process_with_no_run_id_always_builds() {
    let dir = tempfile::tempdir().expect("temp dir");
    let builds = std::cell::Cell::new(0_u32);
    once_per_run(dir.path(), "stamp", None, || {
        builds.set(builds.get() + 1);
    });
    once_per_run(dir.path(), "stamp", None, || {
        builds.set(builds.get() + 1);
    });
    assert_eq!(builds.get(), 2);
    assert!(
        !dir.path().join("stamp.run").exists(),
        "a run-id-less build writes no .run stamp"
    );
}

/// A panicking build records no `.run` stamp, so the next call under
/// the same run id builds again rather than trusting a partial result.
#[test]
fn a_failed_build_leaves_no_stamp() {
    let dir = tempfile::tempdir().expect("temp dir");
    let builds = std::cell::Cell::new(0_u32);
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        once_per_run(dir.path(), "stamp", Some("run-a"), || {
            builds.set(builds.get() + 1);
            panic!("the build failed");
        });
    }));
    assert!(failed.is_err());
    assert_eq!(builds.get(), 1);
    assert!(
        !dir.path().join("stamp.run").exists(),
        "a failed build writes no .run stamp"
    );
    once_per_run(dir.path(), "stamp", Some("run-a"), || {
        builds.set(builds.get() + 1);
    });
    assert_eq!(builds.get(), 2);
}

/// A consumer project manifest: `deps` under `[dependencies]`,
/// `build_deps` under `[build-dependencies]`; empty `src/lib.rs`, and
/// a `build.rs` whenever build deps exist (cargo compiles them only for
/// a package with a build script).
fn consumer_project(dir: &Path, deps: &Value, build_deps: &Value) -> PathBuf {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/lib.rs"), "").unwrap();
    if build_deps
        .as_object()
        .is_some_and(|table| !table.is_empty())
    {
        std::fs::write(dir.join("build.rs"), "fn main() {}\n").unwrap();
    }
    let manifest = dir.join("Cargo.toml");
    std::fs::write(
        &manifest,
        toml_document(&json!({
            "package": { "name": "root", "version": "0.0.0", "edition": "2021" },
            "dependencies": deps,
            "build-dependencies": build_deps,
        })),
    )
    .unwrap();
    manifest
}

#[test]
fn mixed_library_projection_keeps_only_supported_chains() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    for (name, deps) in [
        ("leaf", vec![]),
        ("mixed", vec![("leaf", "1", &[] as &[&str])]),
        ("parent", vec![("mixed", "1", &[])]),
    ] {
        let fixture = Fixture {
            name,
            version: "1.0.0",
            deps,
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        };
        let mut manifest = fixture_manifest(&fixture, &[]);
        if name == "mixed" {
            manifest["lib"] = json!({"crate-type": ["rlib", "cdylib"]});
        }
        publish_manifest(&reg, &fixture, &manifest);
    }
    let manifest = consumer_project(scratch.path(), &json!({"parent": "1"}), &json!({}));
    let resolver = resolver_at(cargo_home.path());
    let targets = [
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "x86_64-unknown-linux-gnu",
    ]
    .map(str::to_owned);
    let outputs = resolver
        .resolve(
            &manifest,
            &stow_resolver::ResolveOptions::default(),
            &targets,
        )
        .unwrap();
    assert_eq!(outputs.len(), targets.len());
    for (target, mut output) in outputs {
        let parent = output.units.iter().find(|u| u.name == "parent").unwrap();
        let plan = stow_resolver::request_plan_parts(
            &output.units,
            std::slice::from_ref(&parent.key),
            &target,
            pinned_rustc_version(),
        )
        .unwrap();
        let supported = target == "x86_64-unknown-linux-gnu";
        assert_eq!(plan.root_task_id.is_some(), supported, "{target}");
        let names = plan
            .graph
            .nodes()
            .iter()
            .map(|n| n.identity.crate_name.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            names,
            if supported {
                BTreeSet::from(["leaf", "mixed", "parent"])
            } else {
                BTreeSet::from(["leaf"])
            },
            "{target}"
        );

        if !supported {
            // Reconstruct a dispatch made before the resolver knew about
            // linked outputs. Neither Cargo manifest loses the cdylib.
            let mixed = output.units.iter_mut().find(|u| u.name == "mixed").unwrap();
            mixed.crate_types.clear();
            let graph = stow_resolver::resolved_task_graph(
                &output.units,
                pinned_rustc_version(),
                &stow_types::node_profile::NodeProfile::Dev,
            )
            .unwrap();
            let (requests, _) = stow_resolver::enqueue_requests_inner(
                &graph,
                &BTreeSet::new(),
                stow_types::api::EnqueueSource::CacheMiss,
                0,
            )
            .unwrap();
            smol::block_on(check_excluded_outputs(
                cargo_home.path(),
                &reg,
                &payload_for(&request_for(&requests, "mixed")),
                &payload_for(&request_for(&requests, "parent")),
            ));
        }
    }
}

async fn check_excluded_outputs(
    home: &Path,
    reg: &Path,
    task: &BuildTaskPayload,
    parent: &BuildTaskPayload,
) {
    use crate::stage::LinkedOutputs;
    use stow_types::artifact::RustCrateType;
    use stow_types::public_cache::ExplicitSpelling;

    async fn resolve(
        home: &Path,
        reg: &Path,
        task: &BuildTaskPayload,
    ) -> Vec<task::PhaseUnitGraph> {
        let (_dir, workspace) = wrapper_workspace(reg, task).await;
        task::fetch_workspace_dependencies(home, task, &workspace)
            .await
            .unwrap();
        task::phase_unit_graphs(home, task, &workspace, CargoSubcommand::Build)
            .await
            .unwrap()
    }

    // Independent wrappers, same local registry and no compilation.
    let graphs = resolve(home, reg, task).await;
    let publisher = resolve(home, reg, task).await;
    let compiler = task::probe_run_toolchain(task).await.unwrap().full_version;
    let projection = |graphs: &[_]| {
        let task::Projection::Local(crate_types) =
            task::verify_dependency_context(task, graphs).unwrap()
        else {
            panic!("expected local linked outputs")
        };
        assert_eq!(crate_types, [RustCrateType::Cdylib, RustCrateType::Rlib]);
        LinkedOutputs::new(task, compiler.clone(), crate_types)
    };
    assert!(task::verify_dependency_context(task, &[]).is_err());
    assert!(task::verify_dependency_context(task, &graphs[..1]).is_err());
    let duplicate = [graphs.as_slice(), &graphs[..1]].concat();
    assert!(task::verify_dependency_context(task, &duplicate).is_err());
    let mut wrong = task.clone();
    wrong.explicit_spelling = ExplicitSpelling::KeysApart;
    assert!(task::verify_dependency_context(&wrong, &graphs).is_err());
    let consumers = resolve(home, reg, parent).await;
    assert!(task::verify_dependency_context(parent, &consumers).is_err());

    let dir = tempfile::tempdir().unwrap();
    let expected = projection(&publisher);
    let builder = projection(&graphs);
    builder.write(dir.path()).await.unwrap();
    let proof = expected.clone().verify(dir.path()).await.unwrap();
    assert!(
        proof
            .applies(&task.task_id, |_, _| panic!("no compiled inputs"))
            .unwrap()
    );
    assert!(proof.compile_keys().is_empty() && proof.file_sha256().is_empty());
    let mut stale = task.clone();
    stale.dependency_subgraph = stow_types::api::TaskSubgraph::default();
    stale.task_id = stale
        .task_node_identity()
        .task_id(&stow_types::identity::DependencyIdentity::leaf().unwrap());
    assert!(task::verify_dependency_context(&stale, &graphs).is_err());
    for claim in [
        LinkedOutputs {
            task: stale,
            ..builder.clone()
        },
        LinkedOutputs {
            compiler: String::new(),
            ..builder.clone()
        },
        LinkedOutputs {
            crate_types: vec![RustCrateType::Rlib],
            ..builder.clone()
        },
    ] {
        claim.write(dir.path()).await.unwrap();
        assert!(expected.clone().verify(dir.path()).await.is_err());
    }
    builder.write(dir.path()).await.unwrap();
    std::fs::write(dir.path().join("upload-plan.json"), b"[]").unwrap();
    assert!(expected.verify(dir.path()).await.is_err());
}

/// Resolve `manifest` on the host triple and return the minted
/// `EnqueueRequest`s — the resolver path's task ids.
fn resolve_requests(cargo_home: &Path, manifest: &Path) -> Vec<EnqueueRequest> {
    resolve_requests_for_profile(
        cargo_home,
        manifest,
        &stow_types::node_profile::NodeProfile::Dev,
    )
}

fn resolve_requests_for_profile(
    cargo_home: &Path,
    manifest: &Path,
    profile: &stow_types::node_profile::NodeProfile,
) -> Vec<EnqueueRequest> {
    let resolver = resolver_at(cargo_home);
    let host = host_triple();
    let out = resolver
        .resolve(
            manifest,
            &stow_resolver::ResolveOptions::default(),
            std::slice::from_ref(&host),
        )
        .expect("resolve consumer project");
    let units = &out
        .iter()
        .find(|(target, _)| *target == host)
        .expect("host triple resolve")
        .1
        .units;
    stow_resolver::resolved_task_graph(units, pinned_rustc_version(), profile)
        .and_then(|graph| {
            stow_resolver::enqueue_requests_inner(
                &graph,
                &std::collections::BTreeSet::new(),
                stow_types::api::EnqueueSource::CacheMiss,
                0,
            )
        })
        .map(|(requests, _uncovered)| requests)
        .expect("enqueue requests")
}

/// The host triple this test binary runs on — the native target.
fn host_triple() -> String {
    static HOST: OnceLock<String> = OnceLock::new();
    HOST.get_or_init(|| {
        let verbose = String::from_utf8(
            std::process::Command::new("rustc")
                .arg("-vV")
                .output()
                .expect("rustc -vV")
                .stdout,
        )
        .expect("rustc -vV is utf8");
        verbose
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .expect("host triple")
            .to_owned()
    })
    .clone()
}

/// The `EnqueueRequest` for `name` — each test names the node it is
/// verifying.
fn request_for(requests: &[EnqueueRequest], name: &str) -> EnqueueRequest {
    requests
        .iter()
        .find(|request| request.crate_name.as_str() == name)
        .unwrap_or_else(|| {
            panic!(
                "no request for {name} among [{}]",
                requests
                    .iter()
                    .map(|request| request.crate_name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
        .clone()
}

/// The payload a dispatch would carry — `manual.rs::task_payload`'s
/// construction, attempt 1.
fn payload_for(request: &EnqueueRequest) -> BuildTaskPayload {
    BuildTaskPayload {
        task_id: request.task_id().expect("request task id"),
        attempt: 1,
        crate_name: request.crate_name.clone(),
        version: request.version.clone(),
        features_json: request.features_json.clone(),
        target: request.target.clone(),
        rustc_version: request.rustc_version.clone(),
        preserve_lockfile: request.preserve_lockfile,
        host_side: request.host_side,
        explicit_spelling: request.explicit_spelling,
        dependency_subgraph: request.dependency_subgraph.clone(),
        profile: request.profile.clone(),
    }
}

/// The real wrapper workspace for `task`, initialized from the local registry's
/// archive through the same path as the build and publish jobs.
async fn wrapper_workspace(reg: &Path, task: &BuildTaskPayload) -> (TempDir, BuildWorkspace) {
    let root = tempfile::tempdir().expect("workspace root");
    let archive = std::fs::read(reg.join(format!("{}-{}.crate", task.crate_name, task.version)))
        .expect("crate archive in local registry");
    let (manifest_path, _) = task::write_wrapper_archive(task, root.path(), archive)
        .await
        .expect("write wrapper archive");
    let workspace = task::resolution_build_workspace(
        manifest_path.clone(),
        manifest_path.parent().expect("wrapper dir").to_path_buf(),
    );
    (root, workspace)
}

/// The nested package needs a dev dependency that the wrapper never sees.
pub async fn nested_workspace() -> (TempDir, TempDir, BuildWorkspace, BuildTaskPayload) {
    let (home, reg) = registry_home();
    let dev = Fixture {
        name: "dev-input",
        version: "1.0.0",
        deps: vec![],
        build_deps: vec![],
        features: &[],
        proc_macro: false,
    };
    let checksum = publish(&reg, &dev);
    let script = Fixture {
        name: "metadata-reader",
        ..dev
    };
    let mut manifest = fixture_manifest(&script, &[]);
    manifest["package"]["build"] = json!("build.rs");
    manifest["dev-dependencies"]["dev-input"] = json!({"version":"1"});
    let lock = toml_document(&json!({
        "version":4, "package":[
            {"name":"dev-input","version":"1.0.0","source":stow_types::wrapper::REGISTRY_SOURCE,"checksum":checksum},
            {"name":script.name,"version":script.version,"dependencies":["dev-input"]},
        ]
    }));
    publish_archive(
        &reg,
        &script,
        &manifest,
        "",
        Some(&lock),
        include_str!("../tests/fixtures/nested-metadata/build.rs"),
    );
    // A local registry stores archives directly. Mirror Cargo's crates.io
    // download layout so the host must still authenticate the archive.
    let cache = reg.join("cache/local");
    std::fs::create_dir_all(&cache).unwrap();
    let archive = reg.join("metadata-reader-1.0.0.crate");
    std::fs::copy(&archive, cache.join(archive.file_name().unwrap())).unwrap();
    let consumer = tempfile::tempdir().unwrap();
    let manifest = consumer_project(consumer.path(), &json!({"metadata-reader":"1"}), &json!({}));
    let requests = resolve_requests(home.path(), &manifest);
    let task = payload_for(&request_for(&requests, script.name));
    let (root, workspace) = wrapper_workspace(&reg, &task).await;
    task::fetch_workspace_dependencies(home.path(), &task, &workspace)
        .await
        .unwrap();
    let capture = workspace.workspace_root().join(".stow-rustc-capture");
    std::fs::create_dir_all(&capture).unwrap();
    (home, root, workspace.with_capture_dir(capture), task)
}

/// The real build-stage checks: fetch the wrapper's deps out of the
/// local registry, then every phase×spelling unit graph the builder's
/// default `build` subcommand plans (`check` and `build`) must mint
/// `task.task_id` — `verify_dependency_context` verbatim — and must
/// name the task's own unit, which the scan's foreign-unit check keys
/// on (`dep_scan::phase_own_units` verbatim). The own units come back
/// keyed by each graph's phase×spelling label.
async fn verify(
    cargo_home: &Path,
    task: &BuildTaskPayload,
    workspace: &BuildWorkspace,
) -> stow_types::error::Result<BTreeMap<String, crate::dep_scan::PhaseOwnUnit>> {
    task::fetch_workspace_dependencies(cargo_home, task, workspace).await?;
    // The release gate tunes its own build. Neither that profile nor a
    // runner override may change the default or configured task we verify.
    let mut runner: Vec<_> = std::env::vars_os().collect();
    runner.extend(
        [
            ("CARGO_PROFILE_DEV_DEBUG", "0"),
            ("CARGO_PROFILE_DEV_CODEGEN_UNITS", "7"),
            ("CARGO_PROFILE_RELEASE_OPT_LEVEL", "1"),
            ("CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_DEBUG", "2"),
            ("CARGO_BUILD_TARGET", "invalid-runner-target"),
            ("CARGO_ENCODED_RUSTFLAGS", "--cfg=runner_only"),
            ("RUSTC_WRAPPER", "invalid-runner-wrapper"),
            ("MACOSX_DEPLOYMENT_TARGET", "11.0"),
        ]
        .map(|(key, value)| (key.into(), value.into())),
    );
    let graphs =
        task::phase_unit_graphs_in(cargo_home, task, workspace, CargoSubcommand::Build, runner)
            .await?;
    let task::Projection::Build(_) = task::verify_dependency_context(task, &graphs)? else {
        return Err(stow_types::stow_error!("expected buildable graph"));
    };
    // The run dir only names each phase's target dir; nothing is read
    // from it.
    let run_dir = Path::new("/stow-run");
    let mut own_units = crate::dep_scan::phase_own_units(task, &graphs, run_dir)?;
    Ok(graphs
        .iter()
        .map(|graph| {
            let own = own_units
                .remove(&graph.target_dir(run_dir))
                .expect("phase_own_units answers for every graph");
            (graph.label(), own)
        })
        .collect())
}

/// The own unit's lib deps as `name [features] Side`, resolved through
/// the phase graph's units.
fn own_dep_summary(own: &crate::dep_scan::PhaseOwnUnit) -> BTreeSet<String> {
    own.own_deps
        .iter()
        .map(|key| {
            let unit = own
                .units
                .iter()
                .find(|unit| &unit.key == key)
                .expect("an own dep is a unit of its graph");
            format!("{} [{}] {:?}", unit.name, unit.features.join(","), key.side)
        })
        .collect()
}

#[test]
fn a_yanked_inactive_dependency_is_resolved_without_becoming_a_unit() {
    let (home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    let fixture = |name| Fixture {
        name,
        version: "1.0.229",
        deps: vec![],
        build_deps: vec![],
        features: &[],
        proc_macro: false,
    };
    let checksum = publish(&reg, &fixture("serde_derive"));
    let core = fixture("serde_core");
    let manifest = fixture_manifest(&core, &[("cfg(any())", "serde_derive", "=1.0.229", &[])]);
    let lock = toml_document(&json!({
        "version": 4,
        "package": [{
            "name": "serde_derive",
            "version": "1.0.229",
            "source": "registry+https://github.com/rust-lang/crates.io-index",
            "checksum": checksum
        }]
    }));
    publish_archive(&reg, &core, &manifest, "", Some(&lock), "fn main() {}");
    let mut parent = fixture("serde");
    parent.deps.push(("serde_core", "=1.0.229", &[]));
    publish(&reg, &parent);
    let consumer = consumer_project(scratch.path(), &json!({"serde": "=1.0.229"}), &json!({}));
    let resolved = resolve_requests(home.path(), &consumer);
    let task = payload_for(&request_for(&resolved, "serde_core"));
    let parent = payload_for(&request_for(&resolved, "serde"));
    assert_eq!(
        task.dependency_subgraph.nodes,
        [] as [stow_types::api::SubgraphNode; 0]
    );
    let path = reg.join("index/se/rd/serde_derive");
    let mut entry: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    entry["yanked"] = json!(true);
    std::fs::write(path, serde_json::to_vec(&entry).unwrap()).unwrap();
    smol::block_on(async {
        for request in [&task, &parent] {
            let (_root, workspace) = wrapper_workspace(&reg, request).await;
            verify(home.path(), request, &workspace)
                .await
                .expect("fetch and verify every phase");
        }
    });
}

/// The scan's own-unit lookup (`dep_scan::phase_own_units`) on real
/// wrapper graphs, for every plain task shape under every phase and
/// spelling its builder runs: a target leaf, a target lib with a lib
/// dep, a target lib with a build script, and the same three on the
/// host side (`[build-dependencies]` of the consumer), plus the host
/// build-tool leaf. A host task's own crate is a build-dependency of
/// the wrapper, so its own-crate edge leaves the wrapper's build-script
/// compile unit; a target task's leaves the wrapper lib (stow#723).
#[test]
fn the_own_unit_is_named_for_every_task_shape() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    let plain = |name: &'static str| Fixture {
        name,
        version: "1.0.0",
        deps: vec![],
        build_deps: vec![],
        features: &[],
        proc_macro: false,
    };
    for name in ["tool", "tleaf", "hleaf"] {
        publish(&reg, &plain(name));
    }
    for (name, dep) in [("tmid", "tleaf"), ("hmid", "hleaf")] {
        publish(
            &reg,
            &Fixture {
                deps: vec![(dep, "1", &[])],
                ..plain(name)
            },
        );
    }
    for name in ["tbs", "hbs"] {
        publish(
            &reg,
            &Fixture {
                build_deps: vec![("tool", "1", &[])],
                ..plain(name)
            },
        );
    }
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "tleaf": "1", "tmid": "1", "tbs": "1" }),
        &json!({ "hleaf": "1", "hmid": "1", "hbs": "1" }),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    // (crate, host side, the own unit's lib deps)
    let shapes: [(&str, bool, &[&str]); 7] = [
        ("tleaf", false, &[]),
        ("tmid", false, &["tleaf [] Target"]),
        ("tbs", false, &[]),
        ("hleaf", true, &[]),
        ("hmid", true, &["hleaf [] Host"]),
        ("hbs", true, &[]),
        ("tool", true, &[]),
    ];
    smol::block_on(async {
        for (name, host_side, own_deps) in shapes {
            let request = requests
                .iter()
                .find(|request| request.crate_name.as_str() == name)
                .unwrap_or_else(|| panic!("a {name} request"));
            assert_eq!(request.host_side, host_side, "{name}'s side");
            let task = payload_for(request);
            let (_root, workspace) = wrapper_workspace(&reg, &task).await;
            let own_units = verify(cargo_home.path(), &task, &workspace)
                .await
                .unwrap_or_else(|error| panic!("{name} verifies: {error}"));
            let expected_phases: &[&str] = if host_side {
                &[
                    "build explicit --target",
                    "build native",
                    "check explicit --target",
                    "check native",
                ]
            } else if name == "tbs" {
                &[
                    "build task-spelled",
                    "check explicit --target compile-time dependencies",
                    "check task-spelled",
                ]
            } else {
                &["build task-spelled", "check task-spelled"]
            };
            assert_eq!(
                own_units.keys().map(String::as_str).collect::<Vec<_>>(),
                expected_phases,
                "{name}: every required phase names its own unit"
            );
            let expected = own_deps
                .iter()
                .map(|dep| (*dep).to_owned())
                .collect::<BTreeSet<_>>();
            for (phase, own) in &own_units {
                assert_eq!(own_dep_summary(own), expected, "{name} {phase}");
            }
        }
    });
}

/// Fixture: the `alloc-stdlib` shape — `a-stdlib` needs `a-nostd`, and
/// whether `a-nostd` gets its `unsafe` feature depends on which consumer
/// resolves it. Two consumer projects mint two different task ids for
/// the same `a-stdlib` tuple, and each one's wrapper reproduces the
/// child context it was dispatched for.
#[test]
fn the_alloc_stdlib_shape_mints_two_ids_and_each_wrapper_verifies() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "a-nostd",
            version: "3.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[("unsafe", &[])],
            proc_macro: false,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "a-stdlib",
            version: "0.3.0",
            deps: vec![("a-nostd", "3", &[])],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    // Consumer A resolves a-nostd plain; consumer B widens it with
    // `unsafe` — the two `a-stdlib` contexts differ in the child
    // feature set alone.
    let manifest_a = consumer_project(
        &scratch.path().join("consumer-a"),
        &json!({ "a-stdlib": "0.3", "a-nostd": "3" }),
        &json!({}),
    );
    let manifest_b = consumer_project(
        &scratch.path().join("consumer-b"),
        &json!({
            "a-stdlib": "0.3",
            "a-nostd": { "version": "3", "features": ["unsafe"] },
        }),
        &json!({}),
    );
    let requests_a = resolve_requests(cargo_home.path(), &manifest_a);
    let requests_b = resolve_requests(cargo_home.path(), &manifest_b);
    let task_a = payload_for(&request_for(&requests_a, "a-stdlib"));
    let task_b = payload_for(&request_for(&requests_b, "a-stdlib"));
    assert_ne!(
        task_a.task_id, task_b.task_id,
        "the same parent tuple over different child features is two tasks"
    );

    smol::block_on(async {
        for task in [&task_a, &task_b] {
            let (_root, workspace) = wrapper_workspace(&reg, task).await;
            verify(cargo_home.path(), task, &workspace)
                .await
                .unwrap_or_else(|error| {
                    panic!("wrapper for {} did not verify: {error:#}", task.task_id)
                });
        }
    });
}

/// A grandchild widened by another consumer must reproduce inside the
/// wrapper: `mid` asks for `leaf[]`, `other` asks for `leaf["wide"]`,
/// the resolve unifies `leaf` at `["wide"]`, and `mid`'s task carries
/// that transitive context — the pin a direct-deps-only dispatch could
/// never express.
#[test]
fn a_grandchild_widened_by_another_consumer_reproduces() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "leaf",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[("wide", &[])],
            proc_macro: false,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "mid",
            version: "1.0.0",
            deps: vec![("leaf", "1", &[])],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "other",
            version: "1.0.0",
            deps: vec![("leaf", "1", &["wide"])],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "mid": "1", "other": "1" }),
        &json!({}),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    let mid = request_for(&requests, "mid");
    let leaf_node = mid
        .dependency_subgraph
        .nodes
        .iter()
        .find(|node| node.crate_name.as_str() == "leaf")
        .expect("mid's subgraph carries leaf");
    assert_eq!(
        leaf_node.features_json.raw(),
        "[\"wide\"]",
        "mid's subgraph pins the widened leaf feature set"
    );

    let task = payload_for(&mid);
    smol::block_on(async {
        let (_root, workspace) = wrapper_workspace(&reg, &task).await;
        verify(cargo_home.path(), &task, &workspace)
            .await
            .expect("widened grandchild context verifies");
    });
}

/// stow#1604: `yaml-rust2 0.13.0` asks for `encoding_rs <0.8.40`, a
/// range over two semver series. A consumer that also needs
/// `encoding_rs 0.7` resolves it to the newest 0.7.x, and the task for
/// `yaml-rust2` carries that edge. The wrapper's lock has to keep it:
/// without, cargo re-resolves the range to the newest series and the
/// context check refuses the build. The other requirement shapes that
/// span series (`>=a, <b`, `*`) go through the same lock.
fn multi_series_requirement_keeps_the_consumers_series(req: &'static str) {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    let publish_encoding = |versions: &[&'static str]| {
        for &version in versions {
            publish(
                &reg,
                &Fixture {
                    name: "encoding_rs",
                    version,
                    deps: vec![],
                    build_deps: vec![],
                    features: &[],
                    proc_macro: false,
                },
            );
        }
    };
    // The consumer locked `encoding_rs` while only the 0.7 series
    // existed; the 0.8 series arrives afterwards, so its lockfile keeps
    // the older series the way a real consumer's does.
    publish_encoding(&["0.7.1", "0.7.2"]);
    publish(
        &reg,
        &Fixture {
            name: "yaml-rust2",
            version: "0.13.0",
            deps: vec![("encoding_rs", req, &[])],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "yaml-rust2": "0.13" }),
        &json!({}),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    publish_encoding(&["0.8.34", "0.8.35"]);
    let yaml = request_for(&requests, "yaml-rust2");
    let encoding: Vec<String> = yaml
        .dependency_subgraph
        .nodes
        .iter()
        .filter(|node| node.crate_name.as_str() == "encoding_rs")
        .map(|node| node.version.to_string())
        .collect();
    assert_eq!(encoding, ["0.7.2"], "the task pins the consumer's series");

    let task = payload_for(&yaml);
    smol::block_on(async {
        let (_root, workspace) = wrapper_workspace(&reg, &task).await;
        verify(cargo_home.path(), &task, &workspace)
            .await
            .unwrap_or_else(|error| panic!("`{req}` re-resolved off the task's graph: {error}"));
        let lock = std::fs::read_to_string(workspace.workspace_root().join("Cargo.lock"))
            .expect("fetched lock");
        assert!(lock.contains("version = \"0.7.2\""), "{lock}");
        assert!(!lock.contains("version = \"0.8."), "{lock}");
    });
}

#[test]
fn an_upper_bounded_requirement_keeps_the_consumers_older_series() {
    multi_series_requirement_keeps_the_consumers_series("<0.8.40");
}

#[test]
fn a_two_sided_requirement_keeps_the_consumers_older_series() {
    multi_series_requirement_keeps_the_consumers_series(">=0.7.0, <0.9.0");
}

#[test]
fn a_wildcard_requirement_keeps_the_consumers_older_series() {
    multi_series_requirement_keeps_the_consumers_series("*");
}

/// A crate consumed as both a build-dependency and a normal
/// dependency at different feature sets mints a host-side and a
/// target-side node; both wrapper shapes verify.
#[test]
fn a_build_dep_and_a_normal_dep_at_different_features_verify() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "shared",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[("norm", &[]), ("bs", &[])],
            proc_macro: false,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "consumer-lib",
            version: "1.0.0",
            deps: vec![("shared", "1", &["norm"])],
            build_deps: vec![("shared", "1", &["bs"])],
            features: &[],
            proc_macro: false,
        },
    );
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "consumer-lib": "1" }),
        &json!({}),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    let target_side = request_for(&requests, "consumer-lib");
    let subgraph = &target_side.dependency_subgraph;
    let host_shared = subgraph
        .nodes
        .iter()
        .filter(|node| node.crate_name.as_str() == "shared" && node.host_side)
        .collect::<Vec<_>>();
    let target_shared = subgraph
        .nodes
        .iter()
        .filter(|node| node.crate_name.as_str() == "shared" && !node.host_side)
        .collect::<Vec<_>>();
    assert_eq!(
        host_shared.len(),
        1,
        "one host-side shared node: {subgraph:?}"
    );
    assert_eq!(host_shared[0].features_json.raw(), "[\"bs\"]");
    assert_eq!(target_shared[0].features_json.raw(), "[\"norm\"]");

    let task = payload_for(&target_side);
    smol::block_on(async {
        let (_root, workspace) = wrapper_workspace(&reg, &task).await;
        verify(cargo_home.path(), &task, &workspace)
            .await
            .expect("split-side context verifies");
    });
}

/// A proc-macro's subtree lives host-side: the macro crate's task is
/// host-side and its dependencies pin under `[build-dependencies]`.
#[test]
fn a_proc_macro_subtree_verifies() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "pm-dep",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "pm",
            version: "1.0.0",
            deps: vec![("pm-dep", "1", &[])],
            build_deps: vec![],
            features: &[],
            proc_macro: true,
        },
    );
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "pm": "1" }),
        &json!({}),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    let pm = request_for(&requests, "pm");
    assert!(pm.host_side, "a proc-macro task is host-side");
    let task = payload_for(&pm);

    smol::block_on(async {
        let (_root, workspace) = wrapper_workspace(&reg, &task).await;
        verify(cargo_home.path(), &task, &workspace)
            .await
            .expect("proc-macro subtree verifies");
    });
}

/// Review item 1's proof: on a host-equals-target triple the native
/// spelling dedups a shared unit into one cargo unit — the conversion
/// re-splits it into the resolver's twin shape, so the resolver's task
/// id, the native `--unit-graph` task id and the explicit `--target`
/// task id all agree for both sides of `shared`.
#[test]
fn native_dedup_shadow_mints_the_resolver_ids() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "shared",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "pm",
            version: "1.0.0",
            deps: vec![("shared", "1", &[])],
            build_deps: vec![],
            features: &[],
            proc_macro: true,
        },
    );
    let host = host_triple();
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "shared": "1", "pm": "1" }),
        &json!({}),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    let shared_target = requests
        .iter()
        .find(|request| request.crate_name.as_str() == "shared" && !request.host_side)
        .expect("target-side shared request");
    let shared_host = requests
        .iter()
        .find(|request| request.crate_name.as_str() == "shared" && request.host_side)
        .expect("host-side shared request");

    // The cargo home must carry a Cargo.lock and the fetched sources —
    // run the real fetch path first.
    let rustc = pinned_rustc_version();
    smol::block_on(async {
        let status = async_process::Command::new("cargo")
            .args(["fetch", "--manifest-path"])
            .arg(&manifest)
            .env("CARGO_HOME", cargo_home.path())
            .env("RUSTUP_TOOLCHAIN", active_toolchain())
            .status()
            .await
            .expect("cargo fetch");
        assert!(status.success(), "cargo fetch on the consumer failed");

        // `--target` rides in `cargo_args` — `resolve_exact`'s `target`
        // parameter only names the triple cargo was given, it does not
        // spell the flag itself.
        let explicit_args = [
            std::ffi::OsString::from("--target"),
            std::ffi::OsString::from(host.as_str()),
        ];
        let env = cargo_home_env(cargo_home.path());
        let unit_graph = |explicit: bool| {
            let (cargo_args, target) = if explicit {
                (&explicit_args[..], Some(host.as_str()))
            } else {
                (&[][..], None)
            };
            stow_cli::resolve_exact_dependency_graph(
                &manifest,
                "check",
                cargo_args,
                target,
                manifest.parent().unwrap(),
                host.as_str(),
                rustc,
                &env,
            )
        };
        // Native spelling: no `--target` — cargo dedups `shared` into
        // one unit; the conversion must re-split the resolver's twins.
        let native = unit_graph(false).await.expect("native unit graph");
        // Explicit spelling: `--target <host triple>` — cargo keeps the
        // two sides distinct; the conversion must agree anyway.
        let explicit = unit_graph(true).await.expect("explicit-target unit graph");

        for (label, graph, target) in [
            ("native", &native, None),
            ("explicit", &explicit, Some(host.as_str())),
        ] {
            let units = graph
                .task_units(target, &host)
                .unwrap_or_else(|error| panic!("{label} unit graph converts: {error}"));
            let resolved = stow_types::unit_graph::resolved_task_graph(&units, rustc)
                .unwrap_or_else(|error| panic!("{label} unit graph resolves: {error}"));
            for (request, side) in [(&shared_target, false), (&shared_host, true)] {
                let identity = request.task_node_identity();
                let index = resolved
                    .nodes()
                    .iter()
                    .position(|node| node.identity == identity)
                    .unwrap_or_else(|| panic!("{label} graph mints {side}-side shared: {units:?}"));
                assert_eq!(
                    resolved.task_id(index).map(str::to_owned).as_deref(),
                    Some(request.task_id().expect("request task id").as_str()),
                    "{label} --unit-graph mints a different id for shared (host_side={side})"
                );
            }
        }
    });
}

/// stow#736: a target-side lib with a proc-macro in its `--extern`
/// closure resolves `KeysApart` — its payload runs the check phase
/// under both invocation spellings, and each spelling's real unit
/// graph mints the one task id (the flag is never identity).
#[test]
fn a_flagged_target_side_task_verifies_under_both_invocations() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "pm",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[],
            proc_macro: true,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "lib",
            version: "1.0.0",
            deps: vec![("pm", "1", &[])],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "lib": "1" }),
        &json!({}),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    let lib = request_for(&requests, "lib");
    assert!(!lib.host_side, "lib is a target-side node");
    assert_eq!(
        lib.explicit_spelling,
        stow_types::public_cache::ExplicitSpelling::KeysApart,
        "a proc-macro dep flags the lib KeysApart"
    );
    let task = payload_for(&lib);

    smol::block_on(async {
        let (_root, workspace) = wrapper_workspace(&reg, &task).await;
        verify(cargo_home.path(), &task, &workspace)
            .await
            .expect("the flagged task verifies under both spellings");
    });
}

fn publish_metadata_fixtures(reg: &Path) {
    for (name, deps, build_deps, source) in [
        (
            "generate",
            vec![],
            vec![],
            include_str!("../tests/fixtures/metadata-replay/lib.rs"),
        ),
        (
            "facade",
            vec!["generate"],
            vec![],
            "pub use generate::process_id;",
        ),
        (
            "consumer_lib",
            vec!["facade"],
            vec![],
            "pub const VALUE: u32 = facade::process_id!();",
        ),
        (
            "script_only",
            vec![],
            vec!["generate"],
            "pub const VALUE: u32 = 1;",
        ),
    ] {
        let dep = |name| (name, "1", &[] as &[&str]);
        let fixture = Fixture {
            name,
            version: "1.0.0",
            deps: deps.into_iter().map(dep).collect(),
            build_deps: build_deps.into_iter().map(dep).collect(),
            features: &[],
            proc_macro: name == "generate",
        };
        publish_manifest_source(reg, &fixture, &fixture_manifest(&fixture, &[]), source);
    }
}

fn metadata_digest(r: &stow_types::capture::CapturedRustcArtifact) -> &str {
    &r.outputs
        .iter()
        .find(|o| o.kind == stow_types::capture::CapturedRustcOutputKind::Rmeta)
        .expect("captured metadata")
        .sha256
}

#[test]
fn metadata_replay_follows_reexports_and_ignores_build_script_dependencies() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish_metadata_fixtures(&reg);
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({"consumer_lib":"1","script_only":"1"}),
        &json!({}),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    let (runtime, capture) = build_binaries();
    smol::block_on(async {
        for (name, expected) in [("consumer_lib", 2), ("script_only", 0)] {
            let owner = payload_for(&request_for(&requests, name));
            let (_root, workspace) = wrapper_workspace(&reg, &owner).await;
            task::fetch_workspace_dependencies(cargo_home.path(), &owner, &workspace)
                .await
                .unwrap();
            let mut graphs = task::phase_unit_graphs(
                cargo_home.path(),
                &owner,
                &workspace,
                CargoSubcommand::Build,
            )
            .await
            .unwrap();
            let task::Projection::Build(replays) =
                task::verify_dependency_context(&owner, &graphs).unwrap()
            else {
                panic!("expected buildable graph")
            };
            let count = graphs.len();
            graphs.extend(replays);
            assert_eq!(graphs.len(), count + expected);
            let dirs = graphs
                .iter()
                .map(|g| g.target_dir(scratch.path()))
                .collect::<BTreeSet<_>>();
            assert_eq!(dirs.len(), graphs.len());
        }
        let owner = payload_for(&request_for(&requests, "consumer_lib"));
        let records = capture_task_invocations(
            cargo_home.path(),
            &reg,
            &owner,
            &runtime,
            &capture,
            &[(task::CargoInvocation::Native, CargoSubcommand::Check); 2],
        )
        .await;
        let rows = records
            .iter()
            .map(|phase| {
                phase
                    .iter()
                    .find(|r| r.crate_name == "consumer_lib")
                    .unwrap()
                    .clone()
            })
            .collect::<Vec<_>>();
        let [first, second] = rows.as_slice() else {
            panic!("two checks")
        };
        crate::dep_scan::require_metadata_repeat(
            &owner,
            &rows,
            &first.target_dir,
            &second.target_dir,
        )
        .unwrap();
        assert!(
            crate::dep_scan::require_metadata_repeat(
                &owner,
                &rows[..1],
                &first.target_dir,
                &second.target_dir
            )
            .is_err()
        );
        let mut unstamped = rows.clone();
        for record in &mut unstamped {
            record.invocation = None;
        }
        assert!(
            crate::dep_scan::require_metadata_repeat(
                &owner,
                &unstamped,
                &first.target_dir,
                &second.target_dir,
            )
            .is_err()
        );
        assert_ne!(metadata_digest(first), metadata_digest(second));
    });
}

/// An altered payload — one feature added on a grandchild node — fails
/// the build-stage check naming that node, and publish rejects a plan
/// claiming a different dependency identity than the closure verified.
#[test]
fn an_altered_subgraph_fails_the_context_check() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "leaf",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[("extra", &[])],
            proc_macro: false,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "taskcrate",
            version: "1.0.0",
            deps: vec![("leaf", "1", &[])],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "taskcrate": "1" }),
        &json!({}),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    let mut task = payload_for(&request_for(&requests, "taskcrate"));

    smol::block_on(async {
        let (_root, workspace) = wrapper_workspace(&reg, &task).await;
        verify(cargo_home.path(), &task, &workspace)
            .await
            .expect("unaltered payload verifies");

        // One feature added to the grandchild: the dispatched context no
        // longer matches what the wrapper compiles, and the error names
        // the differing node.
        // One feature added to the grandchild, task_id re-derived so the
        // payload stays self-consistent — the dispatched context no
        // longer matches what the wrapper compiles, and the check must
        // name the node whose children diverged (the root's children ids
        // carry `leaf`'s identity).
        let mut altered = task.dependency_subgraph.clone();
        for node in &mut altered.nodes {
            if node.crate_name.as_str() == "leaf" {
                node.features_json =
                    stow_types::identity::FeaturesJson::canonicalize(vec!["extra".to_owned()])
                        .expect("features");
            }
        }
        task.dependency_subgraph = altered;
        task.task_id = task
            .dependency_subgraph
            .resolve(&task.task_node_identity(), task.explicit_spelling)
            .expect("altered subgraph resolves")
            .task_id(0)
            .expect("resolved root")
            .to_owned();
        let error = verify(cargo_home.path(), &task, &workspace)
            .await
            .expect_err("altered subgraph fails");
        assert!(
            format!("{error:#}").contains("leaf"),
            "the failure names the differing node: {error:#}"
        );
    });
}

/// Two contexts differing only in a build-dependency's features mint
/// different task ids — and the real sandboxed compile keys differ too,
/// so storage and lookup never merge them.
#[test]
fn differing_build_dep_features_change_the_compile_key() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "bd",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[("on", &[])],
            proc_macro: false,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "taskcrate",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![("bd", "1", &[])],
            features: &[],
            proc_macro: false,
        },
    );
    // Two consumers: one resolves bd plain, one widened — taskcrate's
    // build-dep context differs between them.
    let manifest_a = consumer_project(
        &scratch.path().join("consumer-a"),
        &json!({ "taskcrate": "1" }),
        &json!({}),
    );
    let requests_a = resolve_requests(cargo_home.path(), &manifest_a);
    // For the widened context, resolve a consumer whose OWN build-dep
    // also pulls bd["on"] — simplest: a second consumer crate in the
    // registry that build-depends on bd with the feature.
    publish(
        &reg,
        &Fixture {
            name: "widen",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![("bd", "1", &["on"])],
            features: &[],
            proc_macro: false,
        },
    );
    let manifest_b = consumer_project(
        &scratch.path().join("consumer-b"),
        &json!({ "taskcrate": "1", "widen": "1" }),
        &json!({}),
    );
    let requests_b = resolve_requests(cargo_home.path(), &manifest_b);
    let task_a = payload_for(&request_for(&requests_a, "taskcrate"));
    let task_b = payload_for(&request_for(&requests_b, "taskcrate"));
    assert_ne!(
        task_a.task_id, task_b.task_id,
        "differing build-dep contexts mint different task ids"
    );

    let (runtime, capture) = build_binaries();
    smol::block_on(async {
        let mut metadata: Vec<(String, String)> = Vec::new();
        for task in [&task_a, &task_b] {
            metadata.push(
                capture_build_dep_keys(cargo_home.path(), &reg, task, &runtime, &capture).await,
            );
        }
        assert_ne!(
            metadata[0].0, metadata[1].0,
            "different build-dep contexts give the task crate's build-script unit different compile keys"
        );
        assert_ne!(
            metadata[0].1, metadata[1].1,
            "the dep itself keys differently at a different feature set"
        );
    });
}

/// Run `task`'s sandboxed check phase under its real wrapper workspace
/// and the real capture chain, returning `(build-script compile key, bd
/// c_metadata)` as the captured rustc invocations record them.
///
/// `bd` is a build-dependency: it feeds the build script's rustc
/// invocation, never the lib's `--extern` set. The task crate's
/// build-script unit is where the build-dep context lands — its compile
/// key hashes the dep identities it was given.
async fn capture_build_dep_keys(
    cargo_home: &Path,
    reg: &Path,
    task: &BuildTaskPayload,
    runtime: &Path,
    capture: &Path,
) -> (String, String) {
    let records = capture_task_units(cargo_home, reg, task, runtime, capture).await;
    let build_script = records
        .iter()
        .find(|record| record.crate_name == "build_script_build")
        .expect("build-script rustc invocation recorded");
    let bd = records
        .iter()
        .find(|record| record.crate_name == "bd")
        .expect("bd rustc invocation recorded");
    (build_script.compile_key.clone(), bd.c_metadata.clone())
}

/// Compile through the real sandbox and return the host collector's evidence.
async fn capture_task_units(
    cargo_home: &Path,
    reg: &Path,
    task: &BuildTaskPayload,
    runtime: &Path,
    capture: &Path,
) -> Vec<stow_types::capture::CapturedRustcArtifact> {
    capture_task_invocation(
        cargo_home,
        reg,
        task,
        runtime,
        capture,
        task::CargoInvocation::Task,
    )
    .await
}

async fn capture_task_invocation(
    cargo_home: &Path,
    reg: &Path,
    task: &BuildTaskPayload,
    runtime: &Path,
    capture: &Path,
    invocation: task::CargoInvocation,
) -> Vec<stow_types::capture::CapturedRustcArtifact> {
    capture_task_invocations(
        cargo_home,
        reg,
        task,
        runtime,
        capture,
        &[(invocation, CargoSubcommand::Check)],
    )
    .await
    .pop()
    .expect("single invocation result")
}

/// Run one or more invocations against the same workspace and a single
/// `phase_sandbox` — mirrors `compile_task` so multi-invocation tests do not
/// pay multiple Windows `AppContainer` ACL passes or duplicate `cargo fetch`es
/// (stow#431, stow#1458).
async fn capture_task_invocations(
    cargo_home: &Path,
    reg: &Path,
    task: &BuildTaskPayload,
    runtime: &Path,
    capture: &Path,
    invocations: &[(task::CargoInvocation, CargoSubcommand)],
) -> Vec<Vec<stow_types::capture::CapturedRustcArtifact>> {
    let (_root, workspace) = wrapper_workspace(reg, task).await;
    let capture_dir = workspace.workspace_root().join(".stow-rustc-capture");
    std::fs::create_dir_all(&capture_dir).expect("capture dir");
    let workspace = workspace.with_capture_dir(capture_dir);
    task::fetch_workspace_dependencies(cargo_home, task, &workspace)
        .await
        .expect("fetch deps");
    let run_dir = TempDir::new().expect("run dir");
    let tools_dir = TempDir::new().expect("tools dir");
    let wrappers = stow_shim::materialize_wrapper_shims(tools_dir.path(), runtime, capture)
        .expect("materialize wrapper shims");
    let flags = stow_types::wrapper::task_rustflags(task);
    let setup = PhaseSetup {
        workspace: &workspace,
        cargo_home,
        wrappers: &wrappers,
        runtime_wrapper: runtime,
        capture_wrapper: capture,
        rustflags: &flags,
        target: task.target.as_str(),
        consume_store: None,
    };
    let msvc = task::MsvcToolchain::resolve(task.target.as_str()).expect("MSVC toolchain");
    let (sandbox, mut collector) = phase_sandbox(&setup, run_dir.path(), &msvc)
        .await
        .expect("phase sandbox");
    let ipc_endpoint = sandbox
        .ipc_endpoint()
        .expect("sandbox ipc endpoint")
        .to_path_buf();
    let run = PhaseRun {
        setup: &setup,
        sandbox: &sandbox,
        ipc_endpoint: &ipc_endpoint,
        msvc: &msvc,
    };
    let mut target_dirs = Vec::with_capacity(invocations.len());
    for (index, &(invocation, phase)) in invocations.iter().enumerate() {
        let target_dir = run_dir.path().join(format!("target-{index}"));
        let failure =
            run_sandboxed_phase(&run, task, phase, invocation, &target_dir, &mut collector)
                .await
                .expect("sandboxed Cargo phase");
        assert!(failure.is_none(), "sandboxed {phase:?} failed: {failure:?}");
        target_dirs.push(target_dir);
    }
    let records = collector.into_records().expect("capture records");
    target_dirs
        .into_iter()
        .map(|target_dir| {
            records
                .iter()
                .filter(|record| record.target_dir == target_dir)
                .cloned()
                .collect()
        })
        .collect()
}

#[test]
fn manifest_relative_proc_macro_is_identified_by_real_capture() {
    assert_local_proc_macro("CARGO_MANIFEST_DIR");
}

#[test]
fn output_relative_proc_macro_is_identified_by_real_capture() {
    assert_local_proc_macro("OUT_DIR");
    assert_local_proc_macro("DEBUG_OUTPUT_DIR");
}

fn assert_local_proc_macro(variable: &str) {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    let fixture = Fixture {
        name: "manifest-probe",
        version: "1.0.0",
        deps: vec![],
        build_deps: vec![],
        features: &[],
        proc_macro: true,
    };
    let mut package = fixture_manifest(&fixture, &[]);
    if variable != "CARGO_MANIFEST_DIR" {
        package["package"]["build"] = json!("build.rs");
    }
    let lib = include_str!("../../cli/tests/fixtures/manifest-proc-macro/lib.rs")
        .replace("CARGO_MANIFEST_DIR", variable);
    publish_archive(
        &reg,
        &fixture,
        &package,
        &lib,
        None,
        include_str!("../tests/fixtures/output-alias/build.rs"),
    );
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "manifest-probe": "1" }),
        &json!({}),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    let task = payload_for(&request_for(&requests, "manifest-probe"));
    let (runtime, capture) = build_binaries();
    let records = smol::block_on(capture_task_units(
        cargo_home.path(),
        &reg,
        &task,
        &runtime,
        &capture,
    ));
    let program = records
        .iter()
        .find(|record| record.crate_name == "manifest_probe")
        .expect("macro was compiled");
    assert!(program.nonrelocatable_program);
    assert!(program.restorable);
    assert!(program.crate_types.iter().any(|kind| kind == "proc-macro"));
    assert!(
        program
            .outputs
            .iter()
            .any(|output| output.kind
                == stow_types::capture::CapturedRustcOutputKind::DynamicLibrary)
    );
}

/// `parent`'s target-side child crate names and node index in one task
/// graph — the comparison the resolver side and the `cargo
/// --unit-graph` side each mint for one target.
fn target_side_children(graph: &stow_types::task_graph::ResolvedTaskGraph) -> (Vec<String>, usize) {
    let nodes = graph.nodes();
    let parent = nodes
        .iter()
        .position(|node| node.identity.crate_name.as_str() == "parent" && !node.identity.host_side)
        .expect("graph mints target-side parent");
    let mut names: Vec<String> = nodes[parent]
        .dependencies
        .iter()
        .map(|&child| nodes[child].identity.crate_name.to_string())
        .collect();
    names.sort_unstable();
    (names, parent)
}

/// Item 1's proof, both directions: `parent`'s
/// `[target.'cfg(windows)'.dependencies]` `winleaf` is a child only
/// when the requested target satisfies the gate — cargo's unit graph
/// omits it on the host triple and keeps it on
/// `x86_64-pc-windows-msvc`, and the resolver's projection must mint
/// the same children and the same task id as `cargo --unit-graph` in
/// both (stow#588 — the pre-#588 port let `ignore_inactive_targets`
/// skip the platform gate, so a V1 resolve carried winapi-util's
/// windows-sys dep into a Linux task's children).
#[test]
fn platform_gated_dependencies_match_the_cargo_unit_graph() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "winleaf",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    publish_targeted(
        &reg,
        &Fixture {
            name: "parent",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
        &[("cfg(windows)", "winleaf", "1", &[])],
    );
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "parent": "1" }),
        &json!({}),
    );
    let host = host_triple();
    let windows = "x86_64-pc-windows-msvc";
    // `resolver_at` builds `stow-rustc-shim` — with the real cargo home,
    // which the fixture registry cannot serve its real crates from.
    let resolver = resolver_at(cargo_home.path());
    let rustc = pinned_rustc_version();
    let outputs = resolver
        .resolve(
            &manifest,
            &stow_resolver::ResolveOptions::default(),
            &[host.clone(), windows.to_owned()],
        )
        .expect("resolve consumer project");
    smol::block_on(async {
        // `cargo fetch` without --target fetches every platform's deps,
        // which is what the --unit-graph spellings below read.
        let status = async_process::Command::new("cargo")
            .args(["fetch", "--manifest-path"])
            .arg(&manifest)
            .env("CARGO_HOME", cargo_home.path())
            .env("RUSTUP_TOOLCHAIN", active_toolchain())
            .status()
            .await
            .expect("cargo fetch");
        assert!(status.success(), "cargo fetch on the consumer failed");
        // The host leg's expectation is the host's own cfg answer:
        // `cfg(windows)` fails on a unix host but holds on a Windows
        // host, where host and the explicit windows target coincide —
        // cargo's unit graph includes `winleaf` there, so the resolver
        // must too.
        for (target, leaf_expected) in [(host.as_str(), cfg!(windows)), (windows, true)] {
            let (_, out) = outputs
                .iter()
                .find(|(t, _)| t == target)
                .unwrap_or_else(|| panic!("resolver emits {target}"));
            let resolver_graph = stow_resolver::resolved_task_graph(
                &out.units,
                rustc,
                &stow_types::node_profile::NodeProfile::Dev,
            )
            .unwrap_or_else(|error| panic!("{target} resolver graph: {error}"));
            let graph = stow_cli::resolve_exact_dependency_graph(
                &manifest,
                "check",
                &[
                    std::ffi::OsString::from("--target"),
                    std::ffi::OsString::from(target),
                ],
                Some(target),
                manifest.parent().unwrap(),
                host.as_str(),
                rustc,
                &cargo_home_env(cargo_home.path()),
            )
            .await
            .unwrap_or_else(|error| panic!("{target} cargo --unit-graph: {error}"));
            let units = graph
                .task_units(Some(target), &host)
                .unwrap_or_else(|error| panic!("{target} unit graph converts: {error}"));
            let cargo_graph = stow_types::unit_graph::resolved_task_graph(&units, rustc)
                .unwrap_or_else(|error| panic!("{target} unit graph resolves: {error}"));

            let (resolver_children, resolver_parent) = target_side_children(&resolver_graph);
            let (cargo_children, cargo_parent) = target_side_children(&cargo_graph);
            assert_eq!(
                leaf_expected,
                resolver_children.iter().any(|name| name == "winleaf"),
                "{target}: resolver children {resolver_children:?}"
            );
            assert_eq!(
                resolver_children, cargo_children,
                "{target}: resolver projects a different child set than cargo --unit-graph"
            );
            assert_eq!(
                resolver_graph.task_id(resolver_parent),
                cargo_graph.task_id(cargo_parent),
                "{target}: resolver mints a different task id than cargo --unit-graph"
            );
        }
    });
}

/// stow#726 end to end: `derive_more-impl 2.1.1` publishes `build =
/// false` beside `[build-dependencies] rustc_version`, so cargo plans no
/// unit for `rustc_version` at all. The closure the real unit graphs
/// produce for `derive_more`'s target-side task demands `derive_more`
/// and `derive_more-impl` — and neither admits nor demands
/// `rustc_version`.
#[test]
fn a_build_edge_out_of_a_scriptless_package_mints_no_units() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "rustc_version",
            version: "0.4.1",
            deps: vec![],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    // The `build = false` manifest: `[build-dependencies]` resolves into
    // the lockfile but compiles nothing.
    let impl_fixture = Fixture {
        name: "derive_more-impl",
        version: "2.1.1",
        deps: vec![],
        build_deps: vec![("rustc_version", "0.4", &[])],
        features: &[],
        proc_macro: false,
    };
    let mut impl_manifest = fixture_manifest(&impl_fixture, &[]);
    impl_manifest["package"]["build"] = json!(false);
    publish_manifest(&reg, &impl_fixture, &impl_manifest);
    publish(
        &reg,
        &Fixture {
            name: "derive_more",
            version: "2.1.1",
            deps: vec![("derive_more-impl", "2", &[])],
            build_deps: vec![],
            features: &[("default", &[])],
            proc_macro: false,
        },
    );
    let manifest = consumer_project(
        &scratch.path().join("consumer"),
        &json!({ "derive_more": { "version": "2.1.1", "features": ["default"] } }),
        &json!({}),
    );
    let requests = resolve_requests(cargo_home.path(), &manifest);
    let task = payload_for(&request_for(&requests, "derive_more"));
    assert!(!task.host_side, "derive_more's task is target-side");
    assert_eq!(
        task.features_json.raw(),
        "[\"default\"]",
        "a plain dependency resolves at default features"
    );

    smol::block_on(async {
        let (_root, workspace) = wrapper_workspace(&reg, &task).await;
        task::fetch_workspace_dependencies(cargo_home.path(), &task, &workspace)
            .await
            .expect("fetch deps");
        let graphs =
            task::phase_unit_graphs(cargo_home.path(), &task, &workspace, CargoSubcommand::Build)
                .await
                .expect("phase unit graphs");
        assert!(matches!(
            task::verify_dependency_context(&task, &graphs)
                .expect("the dispatched context verifies"),
            task::Projection::Build(_)
        ));
        let (packages, lib_packages, _) =
            crate::closure::package_sets(&task, &graphs).expect("closure");
        for demanded in ["derive_more", "derive_more-impl"] {
            assert!(
                lib_packages.iter().any(|(name, _)| name == demanded),
                "{demanded} is compiled and must be covered: {lib_packages:?}"
            );
        }
        for set in [&packages, &lib_packages] {
            assert!(
                !set.iter().any(|(name, _)| name == "rustc_version"),
                "cargo plans no rustc_version unit: {set:?}"
            );
        }
    });
}

/// The `md` lib unit a native `build` unit graph links into the root
/// package's build script — the host-side unit, whether cargo shared it
/// with the target side or kept it apart — as its `debuginfo` and its
/// lib dependency units, each `pkg [features] debuginfo`, after the
/// graph's count of `md` lib units (1 shared or host-only, 2 apart). The root is
/// the only path package; `md`'s own build script is a registry unit.
fn host_reached_md(raw: &[u8]) -> (usize, Option<u64>, Vec<String>) {
    let graph: Value = serde_json::from_slice(raw).expect("unit graph json");
    let units = graph["units"].as_array().expect("units");
    let is_kind = |unit: &Value, kind: &str| {
        unit["target"]["kind"]
            .as_array()
            .is_some_and(|kinds| kinds.iter().any(|entry| entry == kind))
    };
    let pkg = |unit: &Value| {
        let id = unit["pkg_id"].as_str().expect("pkg_id");
        id.rsplit_once('#').map_or(id, |(_, name)| name).to_owned()
    };
    let mut scripts = units.iter().filter(|unit| {
        unit["mode"] == "build"
            && is_kind(unit, "custom-build")
            && unit["pkg_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("path+"))
    });
    let script = scripts
        .next()
        .expect("the root's build-script compile unit");
    assert!(
        scripts.next().is_none(),
        "one root build-script compile unit"
    );
    let md = script["dependencies"]
        .as_array()
        .expect("dependencies")
        .iter()
        .map(|dep| &units[usize::try_from(dep["index"].as_u64().expect("index")).unwrap()])
        .find(|unit| pkg(unit).starts_with("md@"))
        .expect("the root's build script links md");
    let mut deps: Vec<String> = md["dependencies"]
        .as_array()
        .expect("dependencies")
        .iter()
        .map(|dep| &units[usize::try_from(dep["index"].as_u64().expect("index")).unwrap()])
        .filter(|unit| is_kind(unit, "lib"))
        .map(|unit| {
            format!(
                "{} {} {}",
                pkg(unit),
                unit["features"],
                unit["profile"]["debuginfo"]
            )
        })
        .collect();
    deps.sort();
    let md_units = units
        .iter()
        .filter(|unit| {
            unit["mode"] == "build" && is_kind(unit, "lib") && pkg(unit).starts_with("md@")
        })
        .count();
    (md_units, md["profile"]["debuginfo"].as_u64(), deps)
}

/// stow#723 end to end: one fixture trio exercises cargo's three
/// native sharing verdicts for a same-feature host/target pair, and
/// each outcome's task id and wrapper compile what the consumer's own
/// `cargo build` does.
///
/// `flags` is the dep whose feature set the context decides; `md`
/// build-depends on `flags` (its host dep) and also sees it as a normal
/// dep in the o2/o3 contexts; `leaf` is a shared leaf. In context o1
/// `md` is only a build-dep — its host unit is weakened (no full
/// debuginfo, no twin). In o2 `md` is both a build and a normal dep
/// with identical dep sets — cargo shares it (one unit, full
/// debuginfo). In o3 the consumer additionally depends on `flags[std]`,
/// so `md`'s host unit links `flags[]` while its target unit links
/// `flags[std]` — cargo keeps them apart, and the host `md` unit
/// retains `debuginfo=2` as a distinct unit. All three contexts must
/// reproduce the consumer's units. The shared script in o2 and the
/// distinct dependencies in o3 each require their own host identity.
#[test]
#[allow(clippy::too_many_lines)] // one scenario per outcome; splitting hides the comparison
fn outcome3_host_task_mints_a_distinct_id_and_verifies() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "flags",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[("std", &[])],
            proc_macro: false,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "leaf",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    publish(
        &reg,
        &Fixture {
            name: "md",
            version: "1.0.0",
            deps: vec![("flags", "1", &[]), ("leaf", "1", &[])],
            build_deps: vec![("flags", "1", &[])],
            features: &[],
            proc_macro: false,
        },
    );
    let host = host_triple();
    let rustc = pinned_rustc_version();
    // Context 1: `md` only ever reaches the host side — no target twin.
    // Its deps' target twins (`flags []`, `leaf []`) are in the resolve,
    // as in o2: the host node's stow#506 shadow edges then match o2's,
    // so the two contexts differ only in `md`'s own twin, the variable
    // under test. Context 2: `md` is a build-dep and a normal dep, flags
    // at `[]` on both — the pair shares. Context 3: the consumer also
    // depends on `flags[std]`, so `md`'s two sides resolve different dep
    // sets.
    let manifests = [
        consumer_project(
            &scratch.path().join("o1"),
            &json!({ "flags": "1", "leaf": "1" }),
            &json!({ "md": "1" }),
        ),
        consumer_project(
            &scratch.path().join("o2"),
            &json!({ "md": "1" }),
            &json!({ "md": "1" }),
        ),
        consumer_project(
            &scratch.path().join("o3"),
            &json!({ "md": "1", "flags": { "version": "1", "features": ["std"] } }),
            &json!({ "md": "1" }),
        ),
    ];

    smol::block_on(async {
        let mut host_task_ids = Vec::new();
        for (label, manifest) in ["o1", "o2", "o3"].iter().zip(&manifests) {
            let requests = resolve_requests(cargo_home.path(), manifest);
            let md_host = requests
                .iter()
                .find(|request| request.crate_name.as_str() == "md" && request.host_side)
                .unwrap_or_else(|| panic!("{label} mints a host-side md request"));
            host_task_ids.push(
                md_host
                    .task_id()
                    .unwrap_or_else(|_| panic!("{label} host md task id")),
            );
            let status = async_process::Command::new("cargo")
                .args(["fetch", "--manifest-path"])
                .arg(manifest)
                .env("CARGO_HOME", cargo_home.path())
                .env("RUSTUP_TOOLCHAIN", active_toolchain())
                .status()
                .await
                .expect("cargo fetch");
            assert!(status.success(), "{label} cargo fetch failed");
            let native = stow_cli::resolve_exact_dependency_graph(
                manifest,
                "build",
                &[],
                None,
                manifest.parent().unwrap(),
                host.as_str(),
                rustc,
                &cargo_home_env(cargo_home.path()),
            )
            .await
            .unwrap_or_else(|error| panic!("{label} native build unit graph: {error}"));
            let consumer = host_reached_md(&native.raw_unit_graph);
            let (md_units, debuginfo, _) = &consumer;
            match *label {
                // o1: no twin — the host md unit is weakened by cargo.
                "o1" => assert_eq!(
                    (*md_units, *debuginfo),
                    (1, Some(0)),
                    "o1: one host md unit, weakened"
                ),
                // o2: shared — one unit at full debuginfo.
                "o2" => assert_eq!(
                    (*md_units, *debuginfo),
                    (1, Some(2)),
                    "o2: one shared md unit at debuginfo=2"
                ),
                // o3: kept apart — the host md unit retains debuginfo=2
                // as a distinct unit.
                "o3" => assert_eq!(
                    (*md_units, *debuginfo),
                    (2, Some(2)),
                    "o3: a distinct host md unit at debuginfo=2"
                ),
                _ => unreachable!(),
            }

            // The owning host task's wrapper compiles the same shape
            // cargo does, and every phase×spelling resolves the
            // dispatched context.
            let task = payload_for(md_host);
            let (_root, workspace) = wrapper_workspace(&reg, &task).await;
            task::fetch_workspace_dependencies(cargo_home.path(), &task, &workspace)
                .await
                .unwrap_or_else(|error| panic!("{label} fetch deps: {error}"));
            let wrapper_native = stow_cli::resolve_exact_dependency_graph(
                workspace.manifest_path(),
                "build",
                &[],
                None,
                workspace.manifest_path().parent().unwrap(),
                host.as_str(),
                rustc,
                &cargo_home_env(cargo_home.path()),
            )
            .await
            .unwrap_or_else(|error| panic!("{label} wrapper native build unit graph: {error}"));
            let wrapper = host_reached_md(&wrapper_native.raw_unit_graph);
            assert_eq!(
                wrapper, consumer,
                "{label}: the host task compiles the consumer's host md unit"
            );
            let graphs = task::phase_unit_graphs(
                cargo_home.path(),
                &task,
                &workspace,
                CargoSubcommand::Build,
            )
            .await
            .unwrap_or_else(|error| panic!("{label} phase unit graphs: {error}"));
            let native_graph = graphs
                .iter()
                .find(|graph| graph.phase() == CargoSubcommand::Build && graph.target().is_none())
                .unwrap_or_else(|| panic!("{label} emits a native build graph"));
            let units = native_graph.task_units();
            let md_host_units = units
                .iter()
                .filter(|unit| {
                    unit.name == "md"
                        && unit.is_crates_io
                        && unit.key.side == stow_types::unit_graph::TaskUnitSide::Host
                        && unit.key.kind == stow_types::unit_graph::TaskUnitKind::Lib
                })
                .count();
            assert_eq!(
                md_host_units, 1,
                "{label}: one host md task unit in the wrapper graph"
            );
            for unit in units.iter().filter(|unit| {
                unit.name == "md" && unit.key.kind == stow_types::unit_graph::TaskUnitKind::Lib
            }) {
                assert_eq!(
                    unit.profile,
                    stow_types::node_profile::NodeProfile::Dev,
                    "{label}: Cargo's native sharing decision preserves the default identity"
                );
            }
            let edges = stow_types::unit_graph::self_twin_edges(units).expect("sharing predicate");
            if *label == "o3" {
                // Cargo links both sides separately. Keep consuming the
                // pinned target even though the task owns its host twin.
                assert!(native_graph.host_library_env(&task).unwrap().is_none());
                assert_eq!(
                    edges.len(),
                    1,
                    "o3: the wrapper graph's md pair is kept apart by the predicate"
                );
            } else {
                assert!(
                    edges.is_empty(),
                    "{label}: the md pair shares — no self-twin edge"
                );
            }
            // The builder's own gate over every build-subcommand phase ×
            // spelling, including the native build phase's
            // cargo-verdict-equals-predicate assertion.
            assert!(matches!(
                task::verify_dependency_context(&task, &graphs)
                    .unwrap_or_else(|error| panic!("{label} build phases verify: {error}")),
                task::Projection::Build(_)
            ));
            let own_units = verify(cargo_home.path(), &task, &workspace)
                .await
                .unwrap_or_else(|error| panic!("{label} task verifies: {error}"));
            // The own unit is the host md in every phase×spelling — in o3
            // never the pinned target twin, whose lib deps are
            // target-side and carry `flags [std]`.
            assert_eq!(
                own_units.len(),
                4,
                "{label}: check and build × two spellings"
            );
            for (phase, own) in &own_units {
                assert_eq!(
                    own_dep_summary(own),
                    BTreeSet::from(["flags [] Host".to_owned(), "leaf [] Host".to_owned()]),
                    "{label} {phase}: the own unit is the host md"
                );
            }
        }
        assert_eq!(
            host_task_ids.into_iter().collect::<BTreeSet<_>>().len(),
            3,
            "host-only, shared script, and distinct library dependencies must not alias"
        );
    });
}

#[test]
fn scriptless_library_rejects_a_spurious_target_pin() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish(
        &reg,
        &Fixture {
            name: "plain",
            version: "1.0.0",
            deps: vec![],
            build_deps: vec![],
            features: &[],
            proc_macro: false,
        },
    );
    let deps = json!({"plain":"1"});
    let path = consumer_project(scratch.path(), &deps, &deps);
    let requests = resolve_requests(cargo_home.path(), &path);
    let mut host = requests.into_iter().find(|r| r.host_side).unwrap();
    assert_eq!(
        host.dependency_subgraph.nodes,
        [] as [stow_types::api::SubgraphNode; 0]
    );
    host.dependency_subgraph
        .nodes
        .push(stow_types::api::SubgraphNode {
            crate_name: host.crate_name.clone(),
            version: host.version.clone(),
            features_json: host.features_json.clone(),
            host_side: false,
            profile: host.profile.clone(),
            keys_apart: false,
            deps: vec![],
        });
    host.dependency_subgraph.root_deps.push(0);
    let task = payload_for(&host);
    smol::block_on(async {
        let (_root, workspace) = wrapper_workspace(&reg, &task).await;
        let error = verify(cargo_home.path(), &task, &workspace)
            .await
            .expect_err("no shared script justifies the target pin");
        assert!(
            error.to_string().contains("different dependency context"),
            "{error}"
        );
    });
}

fn publish_scripted(reg: &Path) {
    let fixture = Fixture {
        name: "scripted",
        version: "1.0.0",
        deps: vec![],
        build_deps: vec![],
        features: &[],
        proc_macro: false,
    };
    let mut manifest = fixture_manifest(&fixture, &[]);
    manifest["package"]["build"] = json!("build.rs");
    publish_manifest(reg, &fixture, &manifest);
}

#[test]
fn configured_native_host_keeps_its_shared_linked_library() {
    configured_native_host_ownership(true);
}

#[test]
fn configured_native_host_with_distinct_settings_has_no_target_pin() {
    configured_native_host_ownership(false);
}

fn configured_native_host_ownership(shared: bool) {
    let (home, reg) = registry_home();
    publish_scripted(&reg);
    let dir = tempfile::tempdir().unwrap();
    let both = json!({"scripted":"1"});
    let manifest = consumer_project(dir.path(), &both, &both);
    let mut project = std::fs::read_to_string(&manifest)
        .unwrap()
        .parse::<toml::Table>()
        .unwrap();
    let profile = json!({"debug":1, "codegen-units":16,
        "build-override":{"debug":1,"codegen-units": if shared {16} else {8}}});
    project.insert(
        "profile".to_owned(),
        toml::Value::try_from(json!({"dev":profile})).unwrap(),
    );
    std::fs::write(&manifest, toml::to_string(&project).unwrap()).unwrap();
    let host = host_triple();
    let stow_resolver::ProjectResolve::Resolved(preheat) = resolver_at(home.path())
        .resolve_project_dir(
            dir.path(),
            std::slice::from_ref(&host),
            pinned_rustc_version(),
            0,
        )
        .unwrap()
    else {
        panic!("native consumer must resolve")
    };
    let tasks: Vec<_> = preheat
        .targets
        .into_iter()
        .flat_map(|(_, tasks)| tasks)
        .filter(|t| !t.profile.is_release())
        .map(|t| payload_for(&t))
        .collect();
    assert_eq!(tasks.len(), 2);
    smol::block_on(async {
        for task in tasks {
            assert!(task.profile.effective().is_some());
            assert_eq!(
                task.dependency_subgraph.nodes.len(),
                usize::from(shared && task.host_side)
            );
            let (_root, workspace) = wrapper_workspace(&reg, &task).await;
            task::fetch_workspace_dependencies(home.path(), &task, &workspace)
                .await
                .unwrap();
            let graphs =
                task::phase_unit_graphs(home.path(), &task, &workspace, CargoSubcommand::Build)
                    .await
                    .unwrap();
            assert!(matches!(
                task::verify_dependency_context(&task, &graphs).unwrap(),
                task::Projection::Build(_)
            ));
            assert_eq!(graphs.len(), 2);
            for graph in graphs {
                assert!(graph.target().is_none());
                let owner = graph.host_library_env(&task).unwrap();
                let owns_link =
                    task.host_side && (shared || graph.phase() == CargoSubcommand::Check);
                assert_eq!(owner.is_some(), owns_link, "{}", graph.label());
            }
        }
    });
}

#[test]
fn shared_script_pins_the_target_in_every_cargo_phase() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    publish_scripted(&reg);
    let resolve = |label: &str, deps: Value| {
        let path = consumer_project(&scratch.path().join(label), &deps, &json!({"scripted":"1"}));
        let requests = resolve_requests(cargo_home.path(), &path);
        payload_for(
            requests
                .iter()
                .find(|r| r.host_side && r.crate_name.as_str() == "scripted")
                .unwrap(),
        )
    };
    let single = resolve("single", json!({}));
    let shared = resolve("shared", json!({"scripted":"1"}));
    assert_ne!(single.task_id, shared.task_id);
    assert_eq!(
        single.dependency_subgraph.nodes,
        [] as [stow_types::api::SubgraphNode; 0]
    );
    assert_eq!(shared.dependency_subgraph.nodes.len(), 1);
    smol::block_on(async {
        for task in [&single, &shared] {
            let (_root, workspace) = wrapper_workspace(&reg, task).await;
            let units = verify(cargo_home.path(), task, &workspace).await.unwrap();
            assert_eq!(units.len(), 4);
            let other = if task.task_id == single.task_id {
                &shared
            } else {
                &single
            };
            let graphs = task::phase_unit_graphs(
                cargo_home.path(),
                task,
                &workspace,
                CargoSubcommand::Build,
            )
            .await
            .unwrap();
            assert!(
                task::verify_dependency_context(other, &graphs).is_err(),
                "reject missing and extra target pins"
            );
        }
    });
}

/// A release host lib keeps opt-level 0 even when its target twin uses
/// opt-level 3. Resolve and verify both profiles through real Cargo.
#[test]
fn native_twin_contexts_preserve_each_profiles_host_settings() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    for (name, deps) in [("leaf", vec![]), ("owner", vec![("leaf", "1", &[][..])])] {
        publish(
            &reg,
            &Fixture {
                name,
                version: "1.0.0",
                deps,
                build_deps: vec![],
                features: &[],
                proc_macro: false,
            },
        );
    }
    let manifest = consumer_project(
        scratch.path(),
        &json!({ "owner": "1" }),
        &json!({ "owner": "1" }),
    );
    smol::block_on(async {
        for profile in stow_types::node_profile::NodeProfile::ALL {
            let requests = resolve_requests_for_profile(cargo_home.path(), &manifest, &profile);
            let owners = requests
                .iter()
                .filter(|request| request.crate_name.as_str() == "owner")
                .collect::<Vec<_>>();
            assert_eq!(owners.len(), 2, "{profile} has host and target tasks");
            for request in owners {
                let task = payload_for(request);
                let (_root, workspace) = wrapper_workspace(&reg, &task).await;
                let own = verify(cargo_home.path(), &task, &workspace)
                    .await
                    .unwrap_or_else(|error| panic!("{profile} host={}: {error}", task.host_side));
                assert_eq!(own.len(), if task.host_side { 4 } else { 2 });
            }
        }
    });
}

fn configured_project(reg: &Path, root: &Path, flags: &str) -> PathBuf {
    for (name, deps, build_deps) in [
        ("leaf", vec![], vec![]),
        ("helper", vec![], vec![]),
        (
            "owner",
            vec![("leaf", "1", &[][..])],
            vec![("helper", "1", &[][..])],
        ),
    ] {
        publish(
            reg,
            &Fixture {
                name,
                version: "1.0.0",
                deps,
                build_deps,
                features: &[],
                proc_macro: false,
            },
        );
    }
    let manifest = consumer_project(root, &json!({"owner":"1"}), &json!({}));
    let mut doc = std::fs::read_to_string(&manifest)
        .unwrap()
        .parse::<toml::Table>()
        .unwrap();
    doc.insert(
        "profile".to_owned(),
        toml::Value::try_from(json!({
            "dev": {
                "codegen-units":16,"debug":1,"build-override":{"debug":1,"codegen-units":8},
                "package":{"leaf":{"opt-level":3}}
            }
        }))
        .unwrap(),
    );
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        doc["profile"]["dev"]
            .as_table_mut()
            .unwrap()
            .insert("split-debuginfo".into(), "unpacked".into());
    }
    std::fs::write(&manifest, toml::to_string(&doc).unwrap()).unwrap();
    std::fs::create_dir_all(root.join(".cargo")).unwrap();
    std::fs::write(
        root.join(".cargo/config.toml"),
        toml::to_string(&json!({"build": {"rustflags": flags}, "env":{"MACOSX_DEPLOYMENT_TARGET":{"value":"12.0","force":true}}})).unwrap(),
    )
    .unwrap();
    manifest
}

/// Check the compiler's actual inputs against the projected node, including
/// the host script. Neither the check nor the link invocation may drift.
#[test]
fn configured_profile_captures_the_requested_compiler_inputs() {
    let (home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    configured_project(
        &reg,
        root,
        "-C symbol-mangling-version=v0 --cfg workspace_client",
    );
    let projection = resolver_at(home.path())
        .resolve_project_dir(root, &[host_triple()], pinned_rustc_version(), 0)
        .unwrap()
        .into_resolved()
        .unwrap();
    let tasks = &projection.targets[0].1;
    let owner = tasks
        .iter()
        .find(|r| r.crate_name.as_str() == "owner" && !r.profile.is_release())
        .unwrap();
    let task = payload_for(owner);
    let (runtime, capture) = build_binaries();
    let records = smol::block_on(capture_task_invocations(
        home.path(),
        &reg,
        &task,
        &runtime,
        &capture,
        &[
            (task::CargoInvocation::Native, CargoSubcommand::Check),
            (task::CargoInvocation::Native, CargoSubcommand::Build),
        ],
    ));
    for (phase, rows) in records.iter().enumerate() {
        for script in [false, true] {
            let record = rows
                .iter()
                .find(|r| r.package.as_deref() == Some("owner") && r.is_build_script() == script)
                .expect("own capture");
            let link = script || phase != 0;
            assert_eq!(record.emit.iter().any(|entry| entry == "link"), link);
            let consumer = record.consumer.as_ref().expect("compiler inputs");
            assert!(
                consumer.matches_node(&task.profile, link, script),
                "phase={phase} script={script} {consumer:?} {:?}",
                task.profile
            );
            let unit = task.profile.effective().unwrap().unit(script).unwrap();
            assert_eq!(
                record.nonrelocatable_program,
                unit.missing_sidecar(
                    task.target.as_str(),
                    &[if script {
                        stow_types::artifact::RustCrateType::Bin
                    } else {
                        stow_types::artifact::RustCrateType::Lib
                    }]
                )
                .is_some()
            );
        }
    }
}

/// Resolve a real consumer through Cargo and give every projected node
/// its own clean CI wrapper. Both phases have to reproduce its identity.
#[test]
fn configured_profiles_round_trip_through_cargo_and_the_publisher_graph() {
    let (home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let flags = "-C symbol-mangling-version=v0 --cfg workspace_client";
    let manifest = configured_project(&reg, root, flags);
    let env = cargo_home_env(home.path());
    let host = host_triple();
    smol::block_on(async {
        let graph = stow_cli::resolve_exact_dependency_graph(
            &manifest,
            "build",
            &["--offline".into()],
            None,
            root,
            &host,
            pinned_rustc_version(),
            &env,
        )
        .await
        .unwrap();
        let units = graph.task_units(None, &host).unwrap();
        let graph =
            stow_types::unit_graph::resolved_task_graph(&units, pinned_rustc_version()).unwrap();
        let (requests, _) = stow_resolver::enqueue_requests_inner(
            &graph,
            &BTreeSet::new(),
            stow_types::api::EnqueueSource::CacheMiss,
            0,
        )
        .unwrap();
        let stow_resolver::ProjectResolve::Resolved(preheat) = resolver_at(home.path())
            .resolve_project_dir(root, std::slice::from_ref(&host), pinned_rustc_version(), 0)
            .unwrap()
        else {
            panic!("the consumer is a stable Cargo workspace")
        };
        let mut expected = requests.clone();
        for task in &mut expected {
            task.source = stow_types::api::EnqueueSource::CrateUpdate;
        }
        let mut dev = preheat
            .targets
            .into_iter()
            .flat_map(|(_, tasks)| tasks)
            .filter(|task| !task.profile.is_release())
            .collect::<Vec<_>>();
        for tasks in [&mut expected, &mut dev] {
            tasks.sort_by_cached_key(|r| r.crate_name.clone());
        }
        assert_eq!(dev, expected);
        assert_eq!(requests.len(), 3);
        for request in requests {
            let task = payload_for(&request);
            let name = task.crate_name.as_str();
            let settings = task.profile.effective().expect("configured node");
            assert_eq!(settings.library().profile.debuginfo, 1);
            assert_eq!(
                settings.library().profile.opt_level,
                if name == "leaf" { "3" } else { "0" }
            );
            assert_eq!(
                settings.library().codegen_units.unwrap().get(),
                if task.host_side { 8 } else { 16 }
            );
            assert_eq!(
                settings
                    .build_script()
                    .map(|unit| unit.codegen_units.unwrap().get()),
                (name == "owner").then_some(8)
            );
            assert_eq!(stow_types::wrapper::task_rustflags(&task), flags);
            assert_eq!(
                task.profile.deployment().iter().collect::<Vec<_>>(),
                [("MACOSX_DEPLOYMENT_TARGET", "12.0")]
            );
            assert!(
                settings
                    .build_script()
                    .is_none_or(|s| s.deployment == settings.library().deployment)
            );
            let (_temp, workspace) = wrapper_workspace(&reg, &task).await;
            let verified = verify(home.path(), &task, &workspace)
                .await
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(verified.len(), 2);
        }
    });
}

/// What the scan and the publisher record of one script compiled under
/// both spellings: each capture is a linked host executable labelled with
/// the spelling that compiled it, and the publisher's own unit graphs owe
/// the script under the native spelling and under the explicit
/// compile-time phase.
async fn assert_scripts_follow_their_spellings(
    cargo_home: &Path,
    owner: &BuildTaskPayload,
    workspace: &BuildWorkspace,
    native_script: &stow_types::capture::CapturedRustcArtifact,
    explicit_script: &stow_types::capture::CapturedRustcArtifact,
) {
    use stow_types::public_cache::{UnitInvocation, UnitKind, UnitShape, UnitSide};
    for (record, invocation) in [
        (native_script, UnitInvocation::Native),
        (explicit_script, UnitInvocation::Target),
    ] {
        assert_eq!(
            crate::dep_scan::capture_unit_shape(
                owner,
                &stow_types::artifact::ArtifactKind::BuildScript,
                record
            )
            .expect("script shape"),
            UnitShape {
                side: UnitSide::Host,
                invocation,
                kind: UnitKind::Linked,
            }
        );
    }
    let graphs = task::phase_unit_graphs(cargo_home, owner, workspace, CargoSubcommand::Build)
        .await
        .expect("owner graphs");
    let owed = crate::shapes::OwnNodeShapes::from_graphs(owner, &graphs).expect("owner shapes");
    let spellings = owed.script_clauses();
    assert_eq!(
        spellings.keys().copied().collect::<Vec<_>>(),
        [UnitInvocation::Native, UnitInvocation::Target]
    );
    assert!(
        spellings[&UnitInvocation::Target]
            .contains("check explicit --target compile-time dependencies"),
        "{spellings:?}"
    );
}

#[test]
fn forwarded_cargo_flags_are_independent_of_phase_paths() {
    let (home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    let fixture = Fixture {
        name: "forwarder",
        version: "1.0.0",
        deps: vec![],
        build_deps: vec![],
        features: &[],
        proc_macro: false,
    };
    let mut manifest = fixture_manifest(&fixture, &[]);
    manifest["package"]["build"] = json!("build.rs");
    publish_archive(
        &reg,
        &fixture,
        &manifest,
        r#"pub const FLAGS:&str=env!("FORWARDED");"#,
        None,
        r#"fn main(){println!("cargo:rustc-env=FORWARDED={}",std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap());}"#,
    );
    let root = consumer_project(scratch.path(), &json!({"forwarder":"1"}), &json!({}));
    let requests = resolve_requests(home.path(), &root);
    let task = payload_for(&request_for(&requests, "forwarder"));
    let (runtime, capture) = build_binaries();
    let phases = smol::block_on(capture_task_invocations(
        home.path(),
        &reg,
        &task,
        &runtime,
        &capture,
        &[
            (task::CargoInvocation::Native, CargoSubcommand::Check),
            (task::CargoInvocation::Explicit, CargoSubcommand::Check),
        ],
    ));
    let forwarded = phases
        .iter()
        .map(|records| {
            let lib = records
                .iter()
                .find(|r| r.crate_name == "forwarder")
                .unwrap();
            lib.native
                .as_ref()
                .unwrap()
                .cargo_directives
                .iter()
                .find(|d| d.contains("FORWARDED="))
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(forwarded[0], forwarded[1]);
    assert!(!forwarded[0].contains("--remap-path-prefix"));
}

/// Library keys can agree while the native and explicit build-script keys differ.
#[test]
fn native_equivalent_library_produces_both_script_shapes_without_recompiling_its_library() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    for name in ["bd", "leaf", "owner"] {
        publish(
            &reg,
            &Fixture {
                name,
                version: "1.0.0",
                deps: if name == "owner" {
                    vec![("leaf", "1", &[])]
                } else {
                    vec![]
                },
                build_deps: if name == "owner" {
                    vec![("bd", "1", &[])]
                } else {
                    vec![]
                },
                features: &[],
                proc_macro: false,
            },
        );
    }
    let manifest = consumer_project(scratch.path(), &json!({"owner": "1"}), &json!({}));
    let requests = resolve_requests(cargo_home.path(), &manifest);
    let owner = payload_for(&request_for(&requests, "owner"));
    assert!(!owner.host_side);
    assert_eq!(
        owner.explicit_spelling,
        stow_types::public_cache::ExplicitSpelling::KeysAsNative
    );
    let (runtime, capture) = build_binaries();
    smol::block_on(async {
        let (_root, workspace) = wrapper_workspace(&reg, &owner).await;
        let phases = verify(cargo_home.path(), &owner, &workspace)
            .await
            .expect("owner context");
        assert_eq!(
            phases.len(),
            3,
            "native check/build plus one script-only phase"
        );
        assert!(phases.contains_key("check explicit --target compile-time dependencies"));
        let mut invocations = capture_task_invocations(
            cargo_home.path(),
            &reg,
            &owner,
            &runtime,
            &capture,
            &[
                (task::CargoInvocation::Task, CargoSubcommand::Check),
                (
                    task::CargoInvocation::ExplicitCompileTime,
                    CargoSubcommand::Check,
                ),
            ],
        )
        .await;
        let explicit = invocations.pop().expect("explicit invocation records");
        let native = invocations.pop().expect("native invocation records");
        let native_script = native
            .iter()
            .find(|r| r.crate_name == "build_script_build")
            .expect("native script");
        let explicit_script = explicit
            .iter()
            .find(|r| r.crate_name == "build_script_build")
            .expect("explicit script");
        assert_ne!(native_script.compile_key, explicit_script.compile_key);
        assert_scripts_follow_their_spellings(
            cargo_home.path(),
            &owner,
            &workspace,
            native_script,
            explicit_script,
        )
        .await;
        assert!(
            explicit
                .iter()
                .all(|r| r.crate_name != "owner" && r.crate_name != "leaf"),
            "compile-time-only phase must not compile target libraries"
        );
        let leaf = payload_for(&request_for(&requests, "leaf"));
        let (_root, workspace) = wrapper_workspace(&reg, &leaf).await;
        let phases = verify(cargo_home.path(), &leaf, &workspace)
            .await
            .expect("leaf context");
        assert_eq!(phases.len(), 2, "scriptless task adds no phase");
        let graphs =
            task::phase_unit_graphs(cargo_home.path(), &leaf, &workspace, CargoSubcommand::Build)
                .await
                .expect("leaf graphs");
        let owed = crate::shapes::OwnNodeShapes::from_graphs(&leaf, &graphs).expect("leaf shapes");
        assert!(
            owed.script_clauses().is_empty(),
            "a crate without a build script owes none"
        );
    });
}

#[test]
fn custom_build_script_path_captures_as_restorable_build_script() {
    let (cargo_home, reg) = registry_home();
    let scratch = tempfile::tempdir().unwrap();
    let fixture = Fixture {
        name: "xcb_like",
        version: "1.0.0",
        deps: vec![],
        build_deps: vec![],
        features: &[],
        proc_macro: false,
    };
    let mut manifest = fixture_manifest(&fixture, &[]);
    manifest["package"]["build"] = json!("build/main.rs");
    publish_manifest(&reg, &fixture, &manifest);

    let consumer = consumer_project(scratch.path(), &json!({"xcb_like": "1"}), &json!({}));
    let requests = resolve_requests(cargo_home.path(), &consumer);
    let task = payload_for(&request_for(&requests, "xcb_like"));
    let (runtime, capture) = build_binaries();
    smol::block_on(async {
        let (_root, workspace) = wrapper_workspace(&reg, &task).await;
        let graphs =
            task::phase_unit_graphs(cargo_home.path(), &task, &workspace, CargoSubcommand::Build)
                .await
                .expect("xcb_like graphs");
        let owed = crate::shapes::OwnNodeShapes::from_graphs(&task, &graphs).expect("owed shapes");
        assert!(
            !owed.script_clauses().is_empty(),
            "unit graph owes the custom-named build script"
        );

        let native = capture_task_units(cargo_home.path(), &reg, &task, &runtime, &capture).await;
        let explicit = capture_task_invocation(
            cargo_home.path(),
            &reg,
            &task,
            &runtime,
            &capture,
            task::CargoInvocation::ExplicitCompileTime,
        )
        .await;
        let native_script = native
            .iter()
            .find(|record| record.crate_name == "build_script_main")
            .expect("native build_script_main recorded");
        let explicit_script = explicit
            .iter()
            .find(|record| record.crate_name == "build_script_main")
            .expect("explicit build_script_main recorded");
        for script in [native_script, explicit_script] {
            assert!(
                script.restorable && script.is_build_script() && script.cargo_bin_name.is_none(),
                "custom-named build script must be captured as restorable BuildScript: {script:?}"
            );
            assert_eq!(script.package.as_deref(), Some("xcb_like"));
        }
        assert_scripts_follow_their_spellings(
            cargo_home.path(),
            &task,
            &workspace,
            native_script,
            explicit_script,
        )
        .await;
    });
}
