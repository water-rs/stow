//! Units the public cache cannot carry still earn the local cache, and
//! nothing about them leaves the machine (stow#1006, stow#978).
//!
//! A git dependency is keyed by the commit its checkout resolves to, a path
//! dependency or workspace member by its source tree digest, a primary
//! package's library/staticlib/proc-macro when incremental compilation is off,
//! a staticlib unit, and a crates.io unit compiled under extra codegen flags
//! by those flags. All of them are served from the local cache across clean
//! target directories and checkouts, invalidate when their source or flags
//! change, are never looked up remotely, and are never journaled as misses.

mod support;

// The shared fixture carries helpers this test does not call; each
// integration binary lints them per target.
#[allow(dead_code)]
mod build_fixture;

use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use build_fixture::{
    RecordedRequests, StoredEntry, cargo_fetch, commit_git_repo, copy_registry_package,
    journal_files, recording_edge, resolved_packages, seed_index_slice, stored_entries,
    stow_build_in_with_env, stow_setup_in,
};

/// The info event a local-cache serve emits.
const SERVED_LOCALLY: &str = "served rustc invocation from local stow artifact cache";

/// The debug event a journal skip emits for a local-only unit.
const NOT_JOURNALED: &str = "local-only unit; not journaled";

/// The two reach values `artifact_cache_entries.reach` stores.
const PUBLIC: i64 = 0;
const LOCAL_ONLY: i64 = 1;

/// How long the detached miss drain is given to show itself after a
/// build returns. A drain that has anything to admit claims the journal
/// within moments; a build with nothing to report spawns none.
const DRAIN_GRACE: Duration = Duration::from_secs(5);

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A line of `stderr` carrying both `event` and the field `crate_name=<name>`.
fn logged(stderr: &str, event: &str, crate_name: &str) -> bool {
    let field = format!("crate_name={crate_name}");
    stderr.lines().any(|line| {
        line.contains(event)
            && line
                .split(&field)
                .nth(1)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
    })
}

/// The rustc spelling of a package name.
fn rustc_name(package: &str) -> String {
    package.replace('-', "_")
}

/// The entries stored for `package`, whichever spelling the store keys
/// the crate by.
fn entries_for<'a>(entries: &'a [StoredEntry], package: &str) -> Vec<&'a StoredEntry> {
    entries
        .iter()
        .filter(|entry| rustc_name(&entry.crate_name) == rustc_name(package))
        .collect()
}

/// A project in its own directory: `dependencies` and `extra` are the
/// manifest's `[dependencies]` body and any further tables, resolved now
/// so the builds under test are not also network tests.
fn write_project(dir: &Path, cargo_home: &Path, name: &str, dependencies: &str, extra: &str) {
    std::fs::create_dir_all(dir.join("src")).expect("create src");
    std::fs::write(dir.join("src").join("main.rs"), "fn main() {}\n").expect("write main.rs");
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\n{dependencies}\n{extra}"
        ),
    )
    .expect("write manifest");
    cargo_fetch(dir, cargo_home);
    stow_setup_in(dir, cargo_home);
}

/// The shared environment of one scenario: one cache, one `CARGO_HOME`,
/// one edge that records what the builds ask the remote for.
struct Scenario {
    root: support::TempDir,
    cargo_home: support::TempDir,
    cache: support::TempDir,
    edge_url: String,
    requests: RecordedRequests,
    /// How many builds ran, naming each one's target dir.
    builds: std::cell::Cell<usize>,
}

impl Scenario {
    fn new() -> Self {
        let (edge_url, requests) = recording_edge();
        Self {
            root: support::tempdir().expect("scenario root"),
            cargo_home: support::tempdir().expect("cargo home"),
            cache: support::tempdir().expect("cache dir"),
            edge_url,
            requests,
            builds: std::cell::Cell::new(0),
        }
    }

    fn project_dir(&self, name: &str) -> PathBuf {
        let dir = self.root.path().join(name);
        std::fs::create_dir_all(&dir).expect("create project dir");
        dir
    }

    /// One `stow build` of `project` into a fresh target dir, returning
    /// the output and the target dir (which holds the miss journal).
    fn build(&self, project: &Path, args: &[&str], env: &[(&str, &str)]) -> (Output, PathBuf) {
        self.build_against(self.cache.path(), project, args, env)
    }

    /// [`build`] against a caller's cache directory instead of the
    /// scenario's shared one.
    fn build_against(
        &self,
        cache: &Path,
        project: &Path,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> (Output, PathBuf) {
        let build_number = self.builds.get() + 1;
        self.builds.set(build_number);
        let target = self.root.path().join(format!("target-{build_number}"));
        let output = self.build_in_target(cache, project, &target, args, env);
        (output, target)
    }

    /// Run `stow` on `project` into a fresh target dir without asserting exit
    /// success (for testing expected failures such as `-D warnings`).
    fn run_unchecked(
        &self,
        project: &Path,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> (Output, PathBuf) {
        let build_number = self.builds.get() + 1;
        self.builds.set(build_number);
        let target = self.root.path().join(format!("target-{build_number}"));
        std::fs::create_dir_all(&target).expect("create target dir");
        let mut env = env.to_vec();
        env.push(("RUST_LOG", "stow_cli=debug"));
        let output = stow_build_in_with_env(
            project,
            args,
            &self.edge_url,
            &self.edge_url,
            self.cache.path(),
            self.cargo_home.path(),
            &target,
            &env,
        );
        (output, target)
    }

    /// Run `stow` on `project` reusing an existing `target` directory (for
    /// testing Cargo's incremental fingerprint invalidation after a cache hit).
    fn build_in_target(
        &self,
        cache: &Path,
        project: &Path,
        target: &Path,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Output {
        std::fs::create_dir_all(target).expect("create target dir");
        let mut env = env.to_vec();
        env.push(("RUST_LOG", "stow_cli=debug"));
        let output = stow_build_in_with_env(
            project,
            args,
            &self.edge_url,
            &self.edge_url,
            cache,
            self.cargo_home.path(),
            target,
            &env,
        );
        assert!(
            output.status.success(),
            "stow {args:?} failed:\n{}",
            stderr_of(&output)
        );
        output
    }

    /// `project` built against a fresh cache whose index slice names
    /// every `entries` key: a remote lookup of one of those units would
    /// fetch its row's bundle, and the request line would carry the
    /// compile key — so `assert_nothing_reported` can fail on a
    /// local-only unit that reaches the remote stage, rather than on
    /// nothing ever looking remotely.
    fn remote_index_build(
        &self,
        project: &Path,
        entries: &[StoredEntry],
        env: &[(&str, &str)],
    ) -> (Output, PathBuf) {
        let cache = support::tempdir().expect("remote index cache");
        let resolved = resolved_packages(project, self.cargo_home.path());
        seed_index_slice(&self.edge_url, cache.path(), entries, &resolved);
        self.build_against(cache.path(), project, &["build", "--offline"], env)
    }

    fn entries(&self) -> Vec<StoredEntry> {
        stored_entries(self.cache.path())
    }

    /// Nothing about the local-only `entries` left the machine: no
    /// request carries one of their keys, and the builds that stored
    /// them (`targets`) left no miss journal or admission behind.
    fn assert_nothing_reported(&self, entries: &[StoredEntry], targets: &[&Path]) {
        std::thread::sleep(DRAIN_GRACE);
        let requests = self.requests.lock().expect("requests lock").clone();
        // A public entry (a build script compiled from crates.io source
        // alone) may legitimately reach the remote stage.
        for entry in entries.iter().filter(|entry| entry.reach == LOCAL_ONLY) {
            for key in [&entry.compile_key, &entry.c_metadata] {
                assert!(
                    !requests
                        .iter()
                        .any(|request| request.contains(key.as_str())),
                    "a remote request carried the local-only key {key} of {}:\n{requests:#?}",
                    entry.crate_name
                );
            }
        }
        assert!(
            !requests
                .iter()
                .any(|request| request.contains("/admissions") || request.contains("/enqueue")),
            "a local-only build posted an admission:\n{requests:#?}"
        );
        for target in targets {
            assert_eq!(
                journal_files(target),
                Vec::<String>::new(),
                "a local-only build left a miss journal in {}",
                target.display()
            );
        }
    }
}

/// A `file://` git repository holding a copy of the registry's
/// `unicode-ident`, and the manifest tail that patches crates.io to it.
fn unicode_ident_git_repo(scenario: &Scenario, home: &Path) -> (PathBuf, String) {
    let repo = scenario.root.path().join("unicode-ident-repo");
    copy_registry_package(scenario.cargo_home.path(), "unicode-ident", &repo);
    let url = commit_git_repo(&repo, home);
    let patch = format!("[patch.crates-io]\nunicode-ident = {{ git = \"{url}\" }}\n");
    (repo, patch)
}

/// Commit a change to the repository's library so it resolves to a new
/// commit.
fn commit_change(repo: &Path, home: &Path) {
    let lib = repo.join("src").join("lib.rs");
    let mut source = std::fs::read_to_string(&lib).expect("read lib.rs");
    source.push_str("\n// a second commit\n");
    std::fs::write(&lib, source).expect("write lib.rs");
    for args in [
        &["add", "--all"][..],
        &[
            "-c",
            "user.name=stow-test",
            "-c",
            "user.email=stow-test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "--message=second",
        ],
    ] {
        let mut git = std::process::Command::new("git");
        git.args(args).current_dir(repo);
        support::sealed_home_env(&mut git, home);
        let output = git.output().expect("run git");
        assert!(
            output.status.success(),
            "git {args:?} failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// The build scripts of `proc-macro2` (once per feature set it was built
/// with) and `quote` are compiled from their crates.io source alone, so
/// they are the only public entries beside the git-bound units.
fn assert_only_build_scripts_public(entries: &[StoredEntry]) {
    let public = entries.iter().filter(|entry| entry.reach == PUBLIC).count();
    assert_eq!(public, 3, "only the build scripts are public: {entries:#?}");
}

/// A consumer the cache has not seen, compiled over the served git
/// unit, is local-only too: serving a local-only entry must not launder
/// its reach into the consumers' bookkeeping. Returns the build's target
/// dir.
fn assert_featured_consumers_local_only(scenario: &Scenario, patch: &str) -> PathBuf {
    let featured = scenario.project_dir("featured");
    write_project(
        &featured,
        scenario.cargo_home.path(),
        "featured",
        "quote = \"1\"\nproc-macro2 = { version = \"1\", features = [\"span-locations\"] }",
        patch,
    );
    let (build, target) = scenario.build(&featured, &["build", "--offline"], &[]);
    let stderr = stderr_of(&build);
    assert!(
        logged(&stderr, SERVED_LOCALLY, "unicode_ident"),
        "the git unit was not served to the featured project:\n{stderr}"
    );
    for package in ["proc_macro2", "quote"] {
        assert!(
            logged(&stderr, NOT_JOURNALED, package),
            "{package} compiled over a served git unit was journaled:\n{stderr}"
        );
    }
    target
}

/// A git dependency (`[patch.crates-io]` to a `file://` repository) is
/// stored local-only, served to a second project at the same commit and
/// missed at another; the crates.io `proc-macro2`/`quote` compiled over
/// it follow it, and none of it is looked up remotely or journaled.
#[test]
fn a_git_unit_and_its_crates_io_consumers_are_local_only() {
    let scenario = Scenario::new();
    let home = scenario.root.path().join("git-home");
    std::fs::create_dir_all(&home).expect("create git home");

    // The registry copy of `unicode-ident` must be extracted before the
    // repository can be made from it.
    let first = scenario.project_dir("first");
    write_project(
        &first,
        scenario.cargo_home.path(),
        "first",
        "quote = \"1\"",
        "",
    );
    let (repo, patch) = unicode_ident_git_repo(&scenario, &home);
    write_project(
        &first,
        scenario.cargo_home.path(),
        "first",
        "quote = \"1\"",
        &patch,
    );

    let (first_build, first_target) = scenario.build(&first, &["build", "--offline"], &[]);
    let first_stderr = stderr_of(&first_build);
    let stored = scenario.entries();
    // `proc-macro2` and `quote` each also store their build script, which
    // is compiled from the crate's own source and depends on no git unit,
    // so it stays public; the library is the one over the git unit.
    for (package, entries) in [("unicode-ident", 1), ("proc-macro2", 2), ("quote", 2)] {
        let rows = entries_for(&stored, package);
        assert_eq!(
            rows.len(),
            entries,
            "{package} was not stored as expected: {stored:#?}"
        );
        assert_eq!(
            rows.iter().filter(|row| row.reach == LOCAL_ONLY).count(),
            1,
            "{package} over a git unit must be local-only exactly once: {stored:#?}"
        );
    }
    assert!(
        logged(&first_stderr, NOT_JOURNALED, "quote"),
        "the crates.io consumer of a git unit was journaled:\n{first_stderr}"
    );

    // A second project at the same commit is served all three.
    let second = scenario.project_dir("second");
    write_project(
        &second,
        scenario.cargo_home.path(),
        "second",
        "quote = \"1\"",
        &patch,
    );
    let (second_build, second_target) = scenario.build(&second, &["build", "--offline"], &[]);
    let second_stderr = stderr_of(&second_build);
    for package in ["unicode_ident", "proc_macro2", "quote"] {
        assert!(
            logged(&second_stderr, SERVED_LOCALLY, package),
            "{package} was not served from the local cache at the same commit:\n{second_stderr}"
        );
    }
    assert_eq!(
        scenario.entries().len(),
        stored.len(),
        "the served build stored entries of its own"
    );

    let featured_target = assert_featured_consumers_local_only(&scenario, &patch);

    // A different commit is a different identity: a miss that stores a
    // second `unicode-ident` entry.
    commit_change(&repo, &home);
    let third = scenario.project_dir("third");
    write_project(
        &third,
        scenario.cargo_home.path(),
        "third",
        "quote = \"1\"",
        &patch,
    );
    let (third_build, third_target) = scenario.build(&third, &["build", "--offline"], &[]);
    let third_stderr = stderr_of(&third_build);
    assert!(
        !logged(&third_stderr, SERVED_LOCALLY, "unicode_ident"),
        "a different commit was served the first commit's entry:\n{third_stderr}"
    );
    let after = scenario.entries();
    let keys = entries_for(&after, "unicode-ident")
        .into_iter()
        .map(|entry| entry.compile_key.clone())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(keys.len(), 2, "two commits share one key: {after:#?}");

    assert_only_build_scripts_public(&after);

    // A remote index that names the stored keys: a local-only unit
    // reaching the remote stage would fetch its row's bundle, and the
    // request line would carry the compile key.
    let (_remote, remote_target) = scenario.remote_index_build(&second, &after, &[]);
    scenario.assert_nothing_reported(
        &after,
        &[
            first_target.as_path(),
            second_target.as_path(),
            featured_target.as_path(),
            third_target.as_path(),
            remote_target.as_path(),
        ],
    );
}

/// A crates.io unit compiled under `RUSTFLAGS="-C target-cpu=<named>"`
/// is stored under a key apart from the stock one, served to a second
/// project under the same flags, and never looked up remotely or
/// journaled. The stock build of the same crates keeps its own entries.
#[test]
fn a_crates_io_unit_under_extra_codegen_is_local_only() {
    let scenario = Scenario::new();
    let dependencies = "cfg-if = \"1\"\nmemchr = \"2\"";
    let flags = [("RUSTFLAGS", "-C target-cpu=generic")];

    let first = scenario.project_dir("first");
    write_project(
        &first,
        scenario.cargo_home.path(),
        "first",
        dependencies,
        "",
    );
    let (first_build, first_target) = scenario.build(&first, &["build", "--offline"], &flags);
    let first_stderr = stderr_of(&first_build);
    let stored = scenario.entries();
    for package in ["cfg-if", "memchr"] {
        let rows = entries_for(&stored, package);
        assert_eq!(rows.len(), 1, "{package} was not stored once: {stored:#?}");
        assert_eq!(rows[0].reach, LOCAL_ONLY, "{package} under flags is public");
        assert!(
            logged(&first_stderr, NOT_JOURNALED, &rustc_name(package)),
            "{package} under extra flags was journaled:\n{first_stderr}"
        );
    }

    let second = scenario.project_dir("second");
    write_project(
        &second,
        scenario.cargo_home.path(),
        "second",
        dependencies,
        "",
    );
    let (second_build, second_target) = scenario.build(&second, &["build", "--offline"], &flags);
    let second_stderr = stderr_of(&second_build);
    for package in ["cfg_if", "memchr"] {
        assert!(
            logged(&second_stderr, SERVED_LOCALLY, package),
            "{package} was not served to the second project:\n{second_stderr}"
        );
    }
    assert_eq!(
        scenario.entries().len(),
        stored.len(),
        "the served build stored entries of its own"
    );

    // Different extra codegen flags miss cleanly and key apart from the first
    // custom-flag build.
    let other_flags = [("RUSTFLAGS", "-C target-cpu=generic -C overflow-checks=off")];
    let (other_build, other_target) = scenario.build(&first, &["build", "--offline"], &other_flags);
    let other_stderr = stderr_of(&other_build);
    for package in ["cfg_if", "memchr"] {
        assert!(
            !logged(&other_stderr, SERVED_LOCALLY, package),
            "{package} served across different custom codegen flags:\n{other_stderr}"
        );
    }
    let after_other = scenario.entries();
    for package in ["cfg-if", "memchr"] {
        let rows = entries_for(&after_other, package);
        assert_eq!(
            rows.len(),
            2,
            "{package} under second flag set did not store a distinct entry: {after_other:#?}"
        );
        assert_ne!(rows[0].compile_key, rows[1].compile_key);
        assert!(rows.iter().all(|row| row.reach == LOCAL_ONLY));
    }

    scenario.assert_nothing_reported(
        &after_other,
        &[
            first_target.as_path(),
            second_target.as_path(),
            other_target.as_path(),
        ],
    );

    // The stock build keys apart: a third, public entry per crate.
    scenario.build(&first, &["build", "--offline"], &[]);
    let all = scenario.entries();
    for package in ["cfg-if", "memchr"] {
        let rows = entries_for(&all, package);
        assert_eq!(rows.len(), 3, "{package} did not key apart: {all:#?}");
        let keys = rows
            .iter()
            .map(|row| row.compile_key.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(keys.len(), 3, "{package} keys collided: {all:#?}");
        assert_eq!(
            rows.iter().filter(|row| row.reach == PUBLIC).count(),
            1,
            "{package} stock entry must be public: {all:#?}"
        );
        assert_eq!(
            rows.iter().filter(|row| row.reach == LOCAL_ONLY).count(),
            2,
            "{package} custom-flag entries must be local-only: {all:#?}"
        );
    }
}

/// Write a path dependency and a two-member workspace (`member` depending on
/// `pathdep`, and root `probe` depending on both) inside `checkout_root`.
fn write_path_and_workspace_checkout(
    checkout_root: &Path,
    cargo_home: &Path,
    leaf_body: &str,
) -> PathBuf {
    let outside = checkout_root.join("pathdep");
    std::fs::create_dir_all(outside.join("src")).expect("create pathdep src");
    std::fs::write(
        outside.join("Cargo.toml"),
        "[package]\nname = \"pathdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write pathdep manifest");
    std::fs::write(outside.join("src").join("lib.rs"), leaf_body).expect("write pathdep lib");

    let project = checkout_root.join("probe");
    let member = project.join("member");
    std::fs::create_dir_all(member.join("src")).expect("create member src");
    std::fs::write(
        member.join("Cargo.toml"),
        "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\npathdep = { path = \"../../pathdep\" }\n",
    )
    .expect("write member manifest");
    std::fs::write(
        member.join("src").join("lib.rs"),
        "pub fn wrapped() -> u32 { pathdep::leaf() + 1 }\n",
    )
    .expect("write member lib");

    write_project(
        &project,
        cargo_home,
        "probe",
        "member = { path = \"member\" }\npathdep = { path = \"../pathdep\" }",
        "[workspace]\nmembers = [\"member\"]\n",
    );
    std::fs::write(
        project.join("src").join("main.rs"),
        "fn main() { let _ = member::wrapped(); }\n",
    )
    .expect("write probe main");
    project
}

// Cargo passes an absolute path for dependencies outside the workspace.
// Map both spellings when the checkout root crosses a symlink.
fn checkout_flags(root: &Path) -> String {
    let canonical = root.canonicalize().unwrap();
    // Windows expands an 8.3 name such as RUNNER~1 and prefixes the
    // canonical path with \\?\. Cargo passes rustc the expanded DOS path.
    let expanded = canonical.to_str().unwrap();
    let expanded = expanded.strip_prefix(r"\\?\").unwrap_or(expanded);
    [root.to_str().unwrap(), expanded]
        .into_iter()
        .map(|path| format!("--remap-path-prefix={path}=stow-ci://workspace"))
        .collect::<Vec<_>>()
        .join("\x1f")
}

#[test]
fn absolute_path_dependencies_observe_the_current_checkout() {
    let scenario = Scenario::new();
    for name in ["checkout-a", "checkout-b"] {
        let checkout = scenario.project_dir(name);
        let project = write_path_and_workspace_checkout(
            &checkout,
            scenario.cargo_home.path(),
            include_str!("fixtures/cache-inputs/absolute.rs"),
        );
        std::fs::write(
            project.join("src/main.rs"),
            "fn main() { println!(\"{}\", pathdep::source()); }",
        )
        .unwrap();
        let (build, target) = scenario.build(&project, &["build", "--offline"], &[]);
        let source = run_built_bin(&target, "debug", "probe");
        assert!(
            Path::new(&source).ends_with(Path::new(name).join("pathdep/src/lib.rs")),
            "{source}"
        );
        assert!(!logged(&stderr_of(&build), SERVED_LOCALLY, "pathdep"));
    }
}

/// Path dependencies and non-primary workspace members are stored in `local/`,
/// hit across clean target directories AND across separate checkouts (binding
/// dependents via materialized outputs), invalidate when source content
/// changes, and never leak to the remote cache (stow#978).
#[test]
fn path_dependencies_and_workspace_members_hit_local_cache_across_checkouts() {
    let scenario = Scenario::new();
    let checkout_a = scenario.project_dir("checkout-a");
    let project_a = write_path_and_workspace_checkout(
        &checkout_a,
        scenario.cargo_home.path(),
        "pub fn leaf() -> u32 { 41 }\n",
    );

    // Build root package `probe` (non-primary `pathdep` and `member` are
    // compiled as dependencies without incremental compilation).
    let flags_a = checkout_flags(&checkout_a);
    let env_a = [("CARGO_ENCODED_RUSTFLAGS", flags_a.as_str())];
    let (first_build, first_target) = scenario.build(&project_a, &["build", "--offline"], &env_a);
    let first_stderr = stderr_of(&first_build);
    let stored = scenario.entries();
    for package in ["pathdep", "member"] {
        let rows = entries_for(&stored, package);
        assert_eq!(
            rows.len(),
            1,
            "{package} was not stored in local/: {stored:#?}"
        );
        assert_eq!(rows[0].reach, LOCAL_ONLY, "{package} must be local-only");
        assert!(
            logged(&first_stderr, NOT_JOURNALED, package),
            "{package} was journaled:\n{first_stderr}"
        );
    }
    // The binary target `probe` is never stored.
    assert!(
        entries_for(&stored, "probe").is_empty(),
        "binary target must not be stored: {stored:#?}"
    );

    // A second checkout in a completely different directory with identical
    // source hits `local/` for both `pathdep` and its dependent `member`.
    let checkout_b = scenario.project_dir("checkout-b");
    let project_b = write_path_and_workspace_checkout(
        &checkout_b,
        scenario.cargo_home.path(),
        "pub fn leaf() -> u32 { 41 }\n",
    );
    let flags_b = checkout_flags(&checkout_b);
    let env_b = [("CARGO_ENCODED_RUSTFLAGS", flags_b.as_str())];
    let (second_build, second_target) = scenario.build(&project_b, &["build", "--offline"], &env_b);
    let second_stderr = stderr_of(&second_build);
    for package in ["pathdep", "member"] {
        assert!(
            logged(&second_stderr, SERVED_LOCALLY, package),
            "{package} did not hit local/ across checkouts:\n{second_stderr}"
        );
    }
    assert_eq!(
        scenario.entries().len(),
        stored.len(),
        "served build across checkouts stored duplicate entries"
    );

    // Editing `pathdep` invalidates BOTH `pathdep` and its dependent `member`.
    std::fs::write(
        checkout_b.join("pathdep").join("src").join("lib.rs"),
        "pub fn leaf() -> u32 { 99 }\n",
    )
    .expect("edit pathdep lib.rs");
    let (edited_build, edited_target) = scenario.build(&project_b, &["build", "--offline"], &env_b);
    let edited_stderr = stderr_of(&edited_build);
    for package in ["pathdep", "member"] {
        assert!(
            !logged(&edited_stderr, SERVED_LOCALLY, package),
            "{package} served stale artifact after pathdep source edit:\n{edited_stderr}"
        );
    }
    let after_edit = scenario.entries();
    for package in ["pathdep", "member"] {
        let keys = entries_for(&after_edit, package)
            .into_iter()
            .map(|entry| entry.compile_key.clone())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            keys.len(),
            2,
            "{package} did not key apart after source edit: {after_edit:#?}"
        );
    }

    // Rebuilding with the edited source in a fresh target dir hits the new entries.
    let (repeat_build, repeat_target) = scenario.build(&project_b, &["build", "--offline"], &env_b);
    let repeat_stderr = stderr_of(&repeat_build);
    for package in ["pathdep", "member"] {
        assert!(
            logged(&repeat_stderr, SERVED_LOCALLY, package),
            "{package} did not hit local/ on repeat after edit:\n{repeat_stderr}"
        );
    }

    let (_remote, remote_target) = scenario.remote_index_build(&project_b, &after_edit, &env_b);
    scenario.assert_nothing_reported(
        &after_edit,
        &[
            first_target.as_path(),
            second_target.as_path(),
            edited_target.as_path(),
            repeat_target.as_path(),
            remote_target.as_path(),
        ],
    );
}

/// Primary packages (`CARGO_PRIMARY_PACKAGE=1`) are stored in `local/` when
/// incremental compilation is off (`CARGO_INCREMENTAL=0` or `--release`) for
/// library units, stay uncached when incremental compilation is enabled, and
/// never touch the remote cache (stow#978).
#[test]
fn primary_library_packages_hit_local_cache_when_incremental_is_off() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("primary-lib");
    std::fs::create_dir_all(project.join("src")).expect("create src");
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"primary-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write manifest");
    std::fs::write(
        project.join("src").join("lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .expect("write lib.rs");
    stow_setup_in(&project, scenario.cargo_home.path());

    // With incremental compilation enabled, the primary package is NOT stored.
    let (_, inc_target) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "1")],
    );
    assert!(
        entries_for(&scenario.entries(), "primary-lib").is_empty(),
        "incremental primary package must not be stored: {:#?}",
        scenario.entries()
    );

    // With `CARGO_INCREMENTAL=0`, the primary library stores in `local/` and
    // hits on a clean target dir.
    let (no_inc_first, no_inc_first_target) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    let no_inc_entries = scenario.entries();
    let rows = entries_for(&no_inc_entries, "primary-lib");
    assert_eq!(
        rows.len(),
        1,
        "CARGO_INCREMENTAL=0 primary library was not stored: {no_inc_entries:#?}"
    );
    assert_eq!(rows[0].reach, LOCAL_ONLY);
    assert!(
        logged(&stderr_of(&no_inc_first), NOT_JOURNALED, "primary_lib"),
        "primary library was journaled:\n{}",
        stderr_of(&no_inc_first)
    );

    let (no_inc_second, no_inc_second_target) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        logged(&stderr_of(&no_inc_second), SERVED_LOCALLY, "primary_lib"),
        "CARGO_INCREMENTAL=0 primary library did not hit local/:\n{}",
        stderr_of(&no_inc_second)
    );

    // Release builds turn incremental off by default: stores a second
    // release-profile entry in `local/` and hits on repeat.
    let (_, rel_first_target) = scenario.build(&project, &["build", "--offline", "--release"], &[]);
    let (rel_second, rel_second_target) =
        scenario.build(&project, &["build", "--offline", "--release"], &[]);
    assert!(
        logged(&stderr_of(&rel_second), SERVED_LOCALLY, "primary_lib"),
        "release primary library did not hit local/:\n{}",
        stderr_of(&rel_second)
    );
    let after_release = scenario.entries();
    assert_eq!(
        entries_for(&after_release, "primary-lib").len(),
        2,
        "dev and release primary library entries must both exist: {after_release:#?}"
    );

    // Editing the primary library source invalidates the cached release entry.
    std::fs::write(
        project.join("src").join("lib.rs"),
        "pub fn answer() -> u32 { 7 }\n",
    )
    .expect("edit lib.rs");
    let (rel_edited, rel_edited_target) =
        scenario.build(&project, &["build", "--offline", "--release"], &[]);
    assert!(
        !logged(&stderr_of(&rel_edited), SERVED_LOCALLY, "primary_lib"),
        "edited primary library served stale entry:\n{}",
        stderr_of(&rel_edited)
    );

    let final_entries = scenario.entries();
    scenario.assert_nothing_reported(
        &final_entries,
        &[
            inc_target.as_path(),
            no_inc_first_target.as_path(),
            no_inc_second_target.as_path(),
            rel_first_target.as_path(),
            rel_second_target.as_path(),
            rel_edited_target.as_path(),
        ],
    );
}

/// Staticlib units (`crate-type = ["staticlib"]`) are stored in `local/`,
/// materialize the platform archive across clean target dirs, invalidate when
/// source changes, and never touch the remote cache (stow#978).
#[test]
fn staticlib_units_hit_local_cache_and_invalidate_on_source_change() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("c-archive");
    std::fs::create_dir_all(project.join("src")).expect("create src");
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"c-archive\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [lib]\ncrate-type = [\"staticlib\"]\n",
    )
    .expect("write manifest");
    std::fs::write(
        project.join("src").join("lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn stow_staticlib_val() -> u32 { 1 }\n",
    )
    .expect("write lib.rs");
    stow_setup_in(&project, scenario.cargo_home.path());

    let (first_build, first_target) =
        scenario.build(&project, &["build", "--offline", "--release"], &[]);
    let stored = scenario.entries();
    let rows = entries_for(&stored, "c-archive");
    assert_eq!(
        rows.len(),
        1,
        "staticlib was not stored in local/: {stored:#?}"
    );
    assert_eq!(rows[0].reach, LOCAL_ONLY, "staticlib must be local-only");
    assert!(
        logged(&stderr_of(&first_build), NOT_JOURNALED, "c_archive"),
        "staticlib was journaled:\n{}",
        stderr_of(&first_build)
    );

    let (second_build, second_target) =
        scenario.build(&project, &["build", "--offline", "--release"], &[]);
    assert!(
        logged(&stderr_of(&second_build), SERVED_LOCALLY, "c_archive"),
        "staticlib did not hit local/ on clean target dir:\n{}",
        stderr_of(&second_build)
    );
    let archive_name = if cfg!(all(windows, target_env = "msvc")) {
        "c_archive.lib"
    } else {
        "libc_archive.a"
    };
    let archive_path = second_target.join("release").join(archive_name);
    assert!(
        archive_path.is_file(),
        "served staticlib archive missing at {}",
        archive_path.display()
    );

    // Editing source invalidates the staticlib entry.
    std::fs::write(
        project.join("src").join("lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn stow_staticlib_val() -> u32 { 2 }\n",
    )
    .expect("edit lib.rs");
    let (edited_build, edited_target) =
        scenario.build(&project, &["build", "--offline", "--release"], &[]);
    assert!(
        !logged(&stderr_of(&edited_build), SERVED_LOCALLY, "c_archive"),
        "edited staticlib served stale archive:\n{}",
        stderr_of(&edited_build)
    );
    let after_edit = scenario.entries();
    assert_eq!(
        entries_for(&after_edit, "c-archive").len(),
        2,
        "edited staticlib did not store a distinct entry: {after_edit:#?}"
    );

    scenario.assert_nothing_reported(
        &after_edit,
        &[
            first_target.as_path(),
            second_target.as_path(),
            edited_target.as_path(),
        ],
    );
}

/// Multi-type `["rlib", "cdylib"]` units (such as `sysinfo 0.27`) are stored
/// in `local/` on non-Windows targets, materialize both the `.rlib` and
/// dynamic library across clean target dirs, invalidate on source edits, and
/// never touch the remote cache.
#[cfg(not(target_os = "windows"))]
#[test]
fn rlib_and_cdylib_units_hit_local_cache_and_invalidate_on_source_change() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("dual-cdylib");
    std::fs::create_dir_all(project.join("src")).expect("create src");
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"dual-cdylib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [lib]\ncrate-type = [\"rlib\", \"cdylib\"]\n",
    )
    .expect("write manifest");
    std::fs::write(
        project.join("src").join("lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn stow_cdylib_val() -> u32 { 1 }\n",
    )
    .expect("write lib.rs");
    stow_setup_in(&project, scenario.cargo_home.path());

    // On macOS without `-C rpath`, rustc bakes `--out-dir` into Mach-O
    // `LC_ID_DYLIB`, so `hash_apple_dylib_identity` intentionally scopes
    // distinct target dirs apart. Enable `-C rpath` on macOS (and test the
    // default Linux ELF build directly with no extra flags).
    let extra_env: &[(&str, &str)] = if cfg!(target_os = "macos") {
        &[("RUSTFLAGS", "-C rpath")]
    } else {
        &[]
    };

    let (first_build, first_target) =
        scenario.build(&project, &["build", "--offline", "--release"], extra_env);
    let stored = scenario.entries();
    let rows = entries_for(&stored, "dual-cdylib");
    assert_eq!(
        rows.len(),
        1,
        "rlib+cdylib unit was not stored in local/: {stored:#?}"
    );
    assert_eq!(rows[0].reach, LOCAL_ONLY, "rlib+cdylib must be local-only");
    assert!(
        logged(&stderr_of(&first_build), NOT_JOURNALED, "dual_cdylib"),
        "rlib+cdylib was journaled:\n{}",
        stderr_of(&first_build)
    );

    let (second_build, second_target) =
        scenario.build(&project, &["build", "--offline", "--release"], extra_env);
    assert!(
        logged(&stderr_of(&second_build), SERVED_LOCALLY, "dual_cdylib"),
        "rlib+cdylib did not hit local/ on clean target dir:\n{}",
        stderr_of(&second_build)
    );
    let dylib_name = if cfg!(target_os = "macos") {
        "libdual_cdylib.dylib"
    } else {
        "libdual_cdylib.so"
    };
    let dylib_path = second_target.join("release").join(dylib_name);
    assert!(
        dylib_path.is_file(),
        "served cdylib missing at {}",
        dylib_path.display()
    );
    let rlib_path = second_target.join("release").join("libdual_cdylib.rlib");
    assert!(
        rlib_path.is_file(),
        "served rlib missing at {}",
        rlib_path.display()
    );

    std::fs::write(
        project.join("src").join("lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn stow_cdylib_val() -> u32 { 2 }\n",
    )
    .expect("edit lib.rs");
    let (edited_build, edited_target) =
        scenario.build(&project, &["build", "--offline", "--release"], extra_env);
    assert!(
        !logged(&stderr_of(&edited_build), SERVED_LOCALLY, "dual_cdylib"),
        "edited rlib+cdylib served stale outputs:\n{}",
        stderr_of(&edited_build)
    );
    let after_edit = scenario.entries();
    assert_eq!(
        entries_for(&after_edit, "dual-cdylib").len(),
        2,
        "edited rlib+cdylib did not store a distinct entry: {after_edit:#?}"
    );

    scenario.assert_nothing_reported(
        &after_edit,
        &[
            first_target.as_path(),
            second_target.as_path(),
            edited_target.as_path(),
        ],
    );
}

/// A proc macro embedding its source directory is reused only at that
/// directory, even when its git source identity is unchanged.
#[test]
fn a_manifest_relative_proc_macro_is_cached_per_source_directory() {
    let mut scenario = Scenario::new();
    let repo = scenario.root.path().join("manifest-probe");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        include_str!("fixtures/manifest-proc-macro/Cargo.toml"),
    )
    .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        include_str!("fixtures/manifest-proc-macro/lib.rs"),
    )
    .unwrap();
    let git_home = scenario.root.path().join("git-home");
    std::fs::create_dir_all(&git_home).unwrap();
    let url = commit_git_repo(&repo, &git_home);
    let dependencies = toml::to_string(&std::collections::BTreeMap::from([(
        "dependencies",
        std::collections::BTreeMap::from([(
            "manifest-probe",
            std::collections::BTreeMap::from([("git", url)]),
        )]),
    )]))
    .unwrap();
    let project = scenario.project_dir("consumer");
    let prepare = |scenario: &Scenario| {
        write_project(
            &project,
            scenario.cargo_home.path(),
            "consumer",
            "",
            &dependencies,
        );
        std::fs::write(
            project.join("src/main.rs"),
            include_str!("fixtures/manifest-proc-macro/consumer.rs"),
        )
        .unwrap();
    };
    prepare(&scenario);
    scenario.build(&project, &["build", "--offline"], &[]);
    let (repeat, _) = scenario.build(&project, &["build", "--offline"], &[]);
    assert!(
        logged(&stderr_of(&repeat), SERVED_LOCALLY, "manifest_probe"),
        "{}",
        stderr_of(&repeat)
    );
    scenario.cargo_home = support::tempdir().unwrap();
    prepare(&scenario);
    let (moved, target) = scenario.build(&project, &["build", "--offline"], &[]);
    assert!(!logged(
        &stderr_of(&moved),
        SERVED_LOCALLY,
        "manifest_probe"
    ));
    let result = std::process::Command::new(
        target
            .join("debug")
            .join(format!("consumer{}", std::env::consts::EXE_SUFFIX)),
    )
    .arg(scenario.cargo_home.path())
    .output()
    .unwrap();
    assert!(result.status.success(), "{}", stderr_of(&result));
    assert_eq!(entries_for(&scenario.entries(), "manifest-probe").len(), 2);
}

fn setup_option_env_workspace(scenario: &Scenario) -> PathBuf {
    let workspace = scenario.project_dir("oe");
    std::fs::create_dir_all(workspace.join("dep/src")).unwrap();
    std::fs::create_dir_all(workspace.join("mid/src")).unwrap();
    std::fs::create_dir_all(workspace.join("tests")).unwrap();
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::write(workspace.join("src/lib.rs"), "").unwrap();

    std::fs::write(
        workspace.join("Cargo.toml"),
        "[workspace]\nmembers = [\"dep\", \"mid\"]\n\n\
         [package]\nname = \"optenv-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dev-dependencies]\noptenv-mid = { path = \"mid\" }\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join("dep/Cargo.toml"),
        "[package]\nname = \"optenv-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join("dep/src/lib.rs"),
        "pub fn port() -> &'static str {\n\
             match option_env!(\"STOW_REPRO_PORT\") {\n\
                 Some(\"\") => \"<empty>\",\n\
                 Some(s) => s,\n\
                 None => \"<unset>\",\n\
             }\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join("mid/Cargo.toml"),
        "[package]\nname = \"optenv-mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\noptenv-dep = { path = \"../dep\" }\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join("mid/src/lib.rs"),
        "pub fn port() -> &'static str {\n\
             optenv_dep::port()\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join("tests/t.rs"),
        "#[test]\n\
         fn check() {\n\
             let expected = match std::env::var(\"STOW_REPRO_PORT\") {\n\
                 Ok(v) if v.is_empty() => \"<empty>\".to_owned(),\n\
                 Ok(v) => v,\n\
                 Err(_) => \"<unset>\".to_owned(),\n\
             };\n\
             assert_eq!(optenv_mid::port(), expected);\n\
         }\n",
    )
    .unwrap();
    cargo_fetch(&workspace, scenario.cargo_home.path());
    stow_setup_in(&workspace, scenario.cargo_home.path());
    workspace
}

/// Local rustc cache entries partition and validate `# env-dep:` reads
/// (`option_env!` / `env!`): changing or unsetting a variable invalidates
/// both the unit and its transitive dependents, multiple values coexist in
/// the local cache without thrashing, and served hits restore `# env-dep:`
/// into `.d` so incremental rebuilds without `cargo clean` still invalidate
/// (stow#1857).
#[test]
fn option_env_invalidates_local_cache_coexists_and_preserves_dep_info() {
    let scenario = Scenario::new();
    let workspace = setup_option_env_workspace(&scenario);

    // 1. Cold build with STOW_REPRO_PORT=11111.
    let (run1, _) = scenario.build(
        &workspace,
        &["test", "--offline", "--test", "t"],
        &[("STOW_REPRO_PORT", "11111")],
    );
    assert!(!logged(&stderr_of(&run1), SERVED_LOCALLY, "optenv_dep"));

    // 2. Clean build with STOW_REPRO_PORT=22222 must miss and bake 22222.
    let (run2, _) = scenario.build(
        &workspace,
        &["test", "--offline", "--test", "t"],
        &[("STOW_REPRO_PORT", "22222")],
    );
    assert!(
        !logged(&stderr_of(&run2), SERVED_LOCALLY, "optenv_dep"),
        "changed option_env! must not serve stale dep:\n{}",
        stderr_of(&run2)
    );
    assert!(
        !logged(&stderr_of(&run2), SERVED_LOCALLY, "optenv_mid"),
        "transitive consumer must not serve stale artifact:\n{}",
        stderr_of(&run2)
    );

    // 3. Clean build with STOW_REPRO_PORT unset must miss both 11111 and 22222.
    let (run3, _) = scenario.build(&workspace, &["test", "--offline", "--test", "t"], &[]);
    assert!(!logged(&stderr_of(&run3), SERVED_LOCALLY, "optenv_dep"));

    // 4. Clean build with STOW_REPRO_PORT="" must distinguish empty from unset.
    let (run4, _) = scenario.build(
        &workspace,
        &["test", "--offline", "--test", "t"],
        &[("STOW_REPRO_PORT", "")],
    );
    assert!(!logged(&stderr_of(&run4), SERVED_LOCALLY, "optenv_dep"));

    // 5. Returning to STOW_REPRO_PORT=11111 in a fresh target dir hits BOTH
    //    optenv_dep AND optenv_mid from the local cache.
    let (run5, target5) = scenario.build(
        &workspace,
        &["test", "--offline", "--test", "t"],
        &[("STOW_REPRO_PORT", "11111")],
    );
    assert!(
        logged(&stderr_of(&run5), SERVED_LOCALLY, "optenv_dep"),
        "returning to cached env value must hit optenv_dep:\n{}",
        stderr_of(&run5)
    );
    assert!(
        logged(&stderr_of(&run5), SERVED_LOCALLY, "optenv_mid"),
        "returning to cached env value must hit transitive optenv_mid:\n{}",
        stderr_of(&run5)
    );

    // 6. Without `cargo clean` (reusing target5 where optenv_dep was served
    //    from stow's cache), changing STOW_REPRO_PORT=55555 must still rebuild
    //    because stow restored `# env-dep:STOW_REPRO_PORT=11111` in `.d`.
    let run6 = scenario.build_in_target(
        scenario.cache.path(),
        &workspace,
        &target5,
        &["test", "--offline", "--test", "t"],
        &[("STOW_REPRO_PORT", "55555")],
    );
    assert!(
        !logged(&stderr_of(&run6), SERVED_LOCALLY, "optenv_dep"),
        "incremental rebuild after env change must not reuse stale dep:\n{}",
        stderr_of(&run6)
    );
}

/// `build.rs` emitting `cargo:rerun-if-env-changed` + `cargo:rustc-env` must
/// invalidate across clean builds under both Cargo 1.100's `Layout::BuildUnit`
/// (`run/stdout`) and legacy `Layout::Shared` (`output`) (stow#1857).
#[test]
fn build_script_rustc_env_invalidates_local_cache_across_layouts() {
    for (label, extra_env) in [
        ("d", &[][..]),
        (
            "s",
            &[("__CARGO_TEMPORARY_BUILD_DIR_NEW_LAYOUT_OPT_OUT", "1")][..],
        ),
    ] {
        let scenario = Scenario::new();
        let workspace = scenario.project_dir(&format!("bs-{label}"));
        std::fs::create_dir_all(workspace.join("dep/src")).unwrap();
        std::fs::create_dir_all(workspace.join("tests")).unwrap();
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/lib.rs"), "").unwrap();

        std::fs::write(
            workspace.join("Cargo.toml"),
            "[workspace]\nmembers = [\"dep\"]\n\n\
             [package]\nname = \"bs-env-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dev-dependencies]\nbs-env-dep = { path = \"dep\" }\n",
        )
        .unwrap();
        std::fs::write(
            workspace.join("dep/Cargo.toml"),
            "[package]\nname = \"bs-env-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            workspace.join("dep/build.rs"),
            "fn main() {\n\
                 println!(\"cargo:rerun-if-env-changed=STOW_REPRO_PORT\");\n\
                 if let Ok(v) = std::env::var(\"STOW_REPRO_PORT\") {\n\
                     println!(\"cargo:rustc-env=STOW_REPRO_PORT={v}\");\n\
                 }\n\
             }\n",
        )
        .unwrap();
        std::fs::write(
            workspace.join("dep/src/lib.rs"),
            "pub fn port() -> &'static str {\n\
                 option_env!(\"STOW_REPRO_PORT\").unwrap_or(\"\")\n\
             }\n",
        )
        .unwrap();
        std::fs::write(
            workspace.join("tests/t.rs"),
            "#[test]\n\
             fn check() {\n\
                 assert_eq!(bs_env_dep::port(), std::env::var(\"STOW_REPRO_PORT\").unwrap());\n\
             }\n",
        )
        .unwrap();
        cargo_fetch(&workspace, scenario.cargo_home.path());
        stow_setup_in(&workspace, scenario.cargo_home.path());

        let env_with = |port: &'static str| {
            let mut env = extra_env.to_vec();
            env.push(("STOW_REPRO_PORT", port));
            env
        };

        let (run1, _) = scenario.build(
            &workspace,
            &["test", "--offline", "--test", "t"],
            &env_with("33333"),
        );
        assert!(!logged(&stderr_of(&run1), SERVED_LOCALLY, "bs_env_dep"));

        let (run2, _) = scenario.build(
            &workspace,
            &["test", "--offline", "--test", "t"],
            &env_with("44444"),
        );
        assert!(
            !logged(&stderr_of(&run2), SERVED_LOCALLY, "bs_env_dep"),
            "{label}: changed cargo:rustc-env must not serve stale artifact:\n{}",
            stderr_of(&run2)
        );

        let (run3, _) = scenario.build(
            &workspace,
            &["test", "--offline", "--test", "t"],
            &env_with("33333"),
        );
        assert!(
            logged(&stderr_of(&run3), SERVED_LOCALLY, "bs_env_dep"),
            "{label}: returning to cached cargo:rustc-env must hit local cache:\n{}",
            stderr_of(&run3)
        );
    }
}

/// A git dependency reading `option_env!` partitions and validates its local
/// cache entries just like a path dependency (stow#1857).
#[test]
fn git_dependency_option_env_partitions_local_cache() {
    let scenario = Scenario::new();
    let repo = scenario.root.path().join("git-optenv-dep");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"git-optenv-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "pub fn val() -> &'static str {\n\
             option_env!(\"STOW_GIT_ENV\").unwrap_or(\"none\")\n\
         }\n",
    )
    .unwrap();
    let git_home = scenario.root.path().join("git-home");
    std::fs::create_dir_all(&git_home).unwrap();
    let url = commit_git_repo(&repo, &git_home);
    let dependencies = toml::to_string(&std::collections::BTreeMap::from([(
        "dependencies",
        std::collections::BTreeMap::from([(
            "git-optenv-dep",
            std::collections::BTreeMap::from([("git", url)]),
        )]),
    )]))
    .unwrap();

    let project = scenario.project_dir("g");
    write_project(&project, scenario.cargo_home.path(), "g", "", &dependencies);
    std::fs::create_dir_all(project.join("tests")).unwrap();
    std::fs::write(
        project.join("tests/t.rs"),
        "#[test]\n\
         fn check() {\n\
             let expected = std::env::var(\"STOW_GIT_ENV\").unwrap_or_else(|_| \"none\".to_owned());\n\
             assert_eq!(git_optenv_dep::val(), expected);\n\
         }\n",
    )
    .unwrap();

    let (run1, _) = scenario.build(
        &project,
        &["test", "--offline", "--test", "t"],
        &[("STOW_GIT_ENV", "alpha")],
    );
    assert!(!logged(&stderr_of(&run1), SERVED_LOCALLY, "git_optenv_dep"));

    let (run2, _) = scenario.build(
        &project,
        &["test", "--offline", "--test", "t"],
        &[("STOW_GIT_ENV", "beta")],
    );
    assert!(
        !logged(&stderr_of(&run2), SERVED_LOCALLY, "git_optenv_dep"),
        "changed option_env! on git dep must miss:\n{}",
        stderr_of(&run2)
    );

    let (run3, _) = scenario.build(
        &project,
        &["test", "--offline", "--test", "t"],
        &[("STOW_GIT_ENV", "alpha")],
    );
    assert!(
        logged(&stderr_of(&run3), SERVED_LOCALLY, "git_optenv_dep"),
        "returning to cached option_env! on git dep must hit:\n{}",
        stderr_of(&run3)
    );
}

/// A locally cached library unit replays its recorded `unused_extern` JSON
/// notification on cache hits so Cargo 1.100 `lints.cargo.unused_dependencies`
/// neither reports false-positive unused dependencies across multi-target test
/// builds nor suppresses genuine unused-dependency warnings (stow#1871).
#[test]
fn cached_lib_replays_unused_extern_json_for_cargo_unused_dependencies() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("repro");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::create_dir_all(project.join("dep_a/src")).unwrap();
    std::fs::create_dir_all(project.join("dep_b/src")).unwrap();

    std::fs::write(
        project.join("dep_a/Cargo.toml"),
        "[package]\nname = \"dep_a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        project.join("dep_a/src/lib.rs"),
        "pub fn a() -> i32 { 1 }\n",
    )
    .unwrap();

    std::fs::write(
        project.join("dep_b/Cargo.toml"),
        "[package]\nname = \"dep_b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        project.join("dep_b/src/lib.rs"),
        "pub fn b() -> i32 { 2 }\n",
    )
    .unwrap();

    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\n\
         name = \"repro\"\n\
         version = \"0.1.0\"\n\
         edition = \"2024\"\n\n\
         [dependencies]\n\
         dep_a = { path = \"dep_a\" }\n\n\
         [dev-dependencies]\n\
         dep_b = { path = \"dep_b\" }\n\n\
         [lints.cargo]\n\
         unused_dependencies = \"deny\"\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/lib.rs"),
        "pub fn use_a() -> i32 { dep_a::a() }\n\
         #[cfg(test)]\n\
         mod tests {\n\
             #[test]\n\
             fn t() { assert_eq!(dep_b::b(), 2); }\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/main.rs"),
        "fn main() { println!(\"{}\", repro::use_a()); }\n",
    )
    .unwrap();
    stow_setup_in(&project, scenario.cargo_home.path());

    // Step 1: populate the local cache with `repro` (lib) while compiling the bin.
    let (run1, _) = scenario.build(
        &project,
        &["build", "--offline", "--bin", "repro"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        !logged(&stderr_of(&run1), SERVED_LOCALLY, "repro"),
        "first build compiles repro locally:\n{}",
        stderr_of(&run1)
    );

    // Step 2: clean target dir — `repro` (lib) must be served from the local
    // cache while `--lib --bins` test targets run real rustc, and Cargo 1.100
    // must finalize without false `unused dependency` errors.
    let (run2, _) = scenario.build(
        &project,
        &["test", "--offline", "--no-run", "--lib", "--bins"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    let stderr2 = stderr_of(&run2);
    assert!(
        logged(&stderr2, SERVED_LOCALLY, "repro"),
        "repro (lib) must be served from the local cache on step 2:\n{stderr2}"
    );
    assert!(
        !stderr2.contains("unused dependency"),
        "served repro (lib) must not trigger false unused dependency lints:\n{stderr2}"
    );
}

/// Serving a library from the local cache must preserve genuine unused
/// dependency diagnostics reported by Cargo 1.100 `lints.cargo.unused_dependencies`
/// (stow#1871).
#[test]
fn cached_lib_preserves_real_unused_dependency_warning() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("repro-warn");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::create_dir_all(project.join("dep_used/src")).unwrap();
    std::fs::create_dir_all(project.join("dep_unused/src")).unwrap();

    std::fs::write(
        project.join("dep_used/Cargo.toml"),
        "[package]\nname = \"dep_used\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        project.join("dep_used/src/lib.rs"),
        "pub fn u() -> i32 { 1 }\n",
    )
    .unwrap();

    std::fs::write(
        project.join("dep_unused/Cargo.toml"),
        "[package]\nname = \"dep_unused\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        project.join("dep_unused/src/lib.rs"),
        "pub fn n() -> i32 { 2 }\n",
    )
    .unwrap();

    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\n\
         name = \"repro_warn\"\n\
         version = \"0.1.0\"\n\
         edition = \"2024\"\n\n\
         [dependencies]\n\
         dep_used = { path = \"dep_used\" }\n\
         dep_unused = { path = \"dep_unused\" }\n\n\
         [lints.cargo]\n\
         unused_dependencies = \"warn\"\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/lib.rs"),
        "pub fn use_dep() -> i32 { dep_used::u() }\n",
    )
    .unwrap();
    stow_setup_in(&project, scenario.cargo_home.path());

    let (run1, _) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    let stderr1 = stderr_of(&run1);
    assert!(
        stderr1.contains("unused dependency `dep_unused`"),
        "first build should warn about genuinely unused dep_unused:\n{stderr1}"
    );

    let (run2, _) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    let stderr2 = stderr_of(&run2);
    assert!(
        logged(&stderr2, SERVED_LOCALLY, "repro_warn"),
        "second build must serve repro_warn (lib) from the local cache:\n{stderr2}"
    );
    assert!(
        stderr2.contains("unused dependency `dep_unused`"),
        "served repro_warn (lib) must replay unused_extern so Cargo still warns about dep_unused:\n{stderr2}"
    );
}

/// Issue #1879: a warning cached under default flags must NOT satisfy
/// `RUSTFLAGS="-D warnings"` (which must miss and fail), and a subsequent
/// default-flag build must hit the local cache and replay the warning verbatim
/// on stderr.
#[test]
fn deny_warnings_misses_cached_warning_and_default_hit_replays_stderr() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("warn_replay");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"warn_replay\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/lib.rs"),
        "pub fn warn_me() -> i32 {\n    let unused_marker_1879 = 7;\n    42\n}\n",
    )
    .unwrap();
    stow_setup_in(&project, scenario.cargo_home.path());

    // Run 1: default flags -> compiles, emits warning, caches artifact + stderr.
    let (run1, _) = scenario.build(&project, &["check", "--offline"], &[]);
    let stderr1 = stderr_of(&run1);
    assert!(
        !logged(&stderr1, SERVED_LOCALLY, "warn_replay"),
        "cold check must compile locally:\n{stderr1}"
    );
    assert!(
        stderr1.contains("unused_marker_1879"),
        "cold check must emit the unused variable warning:\n{stderr1}"
    );

    // Run 2: `-D warnings` -> must miss the cached warning entry and fail!
    let (run2, _) = scenario.run_unchecked(
        &project,
        &["check", "--offline"],
        &[("RUSTFLAGS", "-D warnings")],
    );
    let stderr2 = stderr_of(&run2);
    assert!(
        !run2.status.success(),
        "-D warnings must fail instead of serving a cached warning build:\n{stderr2}"
    );
    assert!(
        !logged(&stderr2, SERVED_LOCALLY, "warn_replay"),
        "-D warnings must miss the default-flag cache entry:\n{stderr2}"
    );
    assert!(
        stderr2.contains("unused_marker_1879"),
        "-D warnings failure must report the diagnostic:\n{stderr2}"
    );

    // Run 3: back to default flags in a clean target dir -> hits local cache
    // and replays the original warning on stderr.
    let (run3, _) = scenario.build(&project, &["check", "--offline"], &[]);
    let stderr3 = stderr_of(&run3);
    assert!(
        logged(&stderr3, SERVED_LOCALLY, "warn_replay"),
        "default-flag repeat must hit local cache:\n{stderr3}"
    );
    assert!(
        stderr3.contains("unused_marker_1879"),
        "local cache hit must replay the captured warning verbatim on stderr:\n{stderr3}"
    );
}

/// Issue #1879: `cargo check` followed by `cargo clippy` (and `cargo clippy -- -D warnings`)
/// must never hit plain `rustc`'s cache; `clippy-driver` caches in an isolated
/// local namespace and replays exact clippy warnings on repeat `cargo clippy`.
#[test]
fn cargo_check_and_cargo_clippy_are_isolated_and_replay_clippy_warnings() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("clippy_iso");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"clippy_iso\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    // `v.len() == 0` is clean under plain `rustc` and triggers `clippy::len_zero`.
    std::fs::write(
        project.join("src/lib.rs"),
        "pub fn check_empty(v: &[u8]) -> bool {\n    v.len() == 0\n}\n",
    )
    .unwrap();
    stow_setup_in(&project, scenario.cargo_home.path());

    // Step 1: `stow check` warms plain rustc's local cache with zero warnings.
    let (check1, _) = scenario.build(&project, &["check", "--offline"], &[]);
    let check1_err = stderr_of(&check1);
    assert!(!logged(&check1_err, SERVED_LOCALLY, "clippy_iso"));
    assert!(
        !check1_err.contains("clippy::len_zero"),
        "plain rustc check must not emit clippy lints:\n{check1_err}"
    );

    // Step 2: `stow clippy` must MISS rustc's cache, run `clippy-driver`,
    // emit `clippy::len_zero`, and store into the isolated clippy namespace.
    let (clippy1, _) = scenario.build(&project, &["clippy", "--offline"], &[]);
    let clippy1_err = stderr_of(&clippy1);
    assert!(
        !logged(&clippy1_err, SERVED_LOCALLY, "clippy_iso"),
        "first clippy run must miss plain rustc's cached entry:\n{clippy1_err}"
    );
    assert!(
        clippy1_err.contains("len_zero") || clippy1_err.contains("length comparison to zero"),
        "clippy must emit len_zero warning:\n{clippy1_err}"
    );

    // Step 3: `stow clippy -- -D warnings` must MISS both rustc and default clippy, and fail.
    let (clippy_deny, _) = scenario.run_unchecked(
        &project,
        &["clippy", "--offline", "--", "-D", "warnings"],
        &[],
    );
    let clippy_deny_err = stderr_of(&clippy_deny);
    assert!(
        !clippy_deny.status.success(),
        "clippy -- -D warnings must fail:\n{clippy_deny_err}"
    );
    assert!(
        !logged(&clippy_deny_err, SERVED_LOCALLY, "clippy_iso"),
        "clippy -- -D warnings must miss cached non-deny clippy entry:\n{clippy_deny_err}"
    );

    // Step 4: repeat `stow clippy` into a clean target dir hits isolated
    // `clippy-driver` cache and replays exact clippy warnings on stderr.
    let (clippy2, _) = scenario.build(&project, &["clippy", "--offline"], &[]);
    let clippy2_err = stderr_of(&clippy2);
    assert!(
        logged(&clippy2_err, SERVED_LOCALLY, "clippy_iso"),
        "repeat clippy must hit isolated clippy-driver cache:\n{clippy2_err}"
    );
    assert!(
        clippy2_err.contains("len_zero") || clippy2_err.contains("length comparison to zero"),
        "clippy cache hit must replay exact clippy warning on stderr:\n{clippy2_err}"
    );

    // Step 5: repeat `stow check` into a clean target dir still hits plain
    // rustc's cache without emitting clippy warnings.
    let (check2, _) = scenario.build(&project, &["check", "--offline"], &[]);
    let check2_err = stderr_of(&check2);
    assert!(
        logged(&check2_err, SERVED_LOCALLY, "clippy_iso"),
        "repeat check must hit plain rustc cache:\n{check2_err}"
    );
    assert!(
        !check2_err.contains("clippy::len_zero")
            && !check2_err.contains("length comparison to zero"),
        "plain check cache hit must not emit clippy warnings:\n{check2_err}"
    );
}

/// Issue #1879: editing `clippy.toml` or changing a `CLIPPY_*` env var must
/// invalidate the `clippy-driver` cache and surface the updated clippy lints.
#[test]
fn clippy_toml_and_clippy_env_changes_invalidate_clippy_cache() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("clippy_cfg");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"clippy_cfg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/lib.rs"),
        "pub fn four_args(a: i32, b: i32, c: i32, d: i32) -> i32 {\n    a + b + c + d\n}\n",
    )
    .unwrap();
    std::fs::write(
        project.join("clippy.toml"),
        "too-many-arguments-threshold = 5\n",
    )
    .unwrap();
    stow_setup_in(&project, scenario.cargo_home.path());

    // Run 1: threshold = 5 -> clean, cached.
    let (run1, _) = scenario.build(&project, &["clippy", "--offline"], &[]);
    let err1 = stderr_of(&run1);
    assert!(!logged(&err1, SERVED_LOCALLY, "clippy_cfg"));
    assert!(
        !err1.contains("too_many_arguments"),
        "threshold 5 must not warn on 4 args:\n{err1}"
    );

    // Run 2: lower threshold in `clippy.toml` to 3 -> MUST MISS and warn!
    std::fs::write(
        project.join("clippy.toml"),
        "too-many-arguments-threshold = 3\n",
    )
    .unwrap();
    let (run2, _) = scenario.build(&project, &["clippy", "--offline"], &[]);
    let err2 = stderr_of(&run2);
    assert!(
        !logged(&err2, SERVED_LOCALLY, "clippy_cfg"),
        "editing clippy.toml must invalidate clippy-driver cache:\n{err2}"
    );
    assert!(
        err2.contains("too_many_arguments") || err2.contains("too many arguments"),
        "threshold 3 must warn on 4 args:\n{err2}"
    );

    // Run 3: repeat with same `clippy.toml` -> hits & replays warning.
    let (run3, _) = scenario.build(&project, &["clippy", "--offline"], &[]);
    let err3 = stderr_of(&run3);
    assert!(
        logged(&err3, SERVED_LOCALLY, "clippy_cfg"),
        "repeat clippy with unchanged clippy.toml must hit:\n{err3}"
    );
    assert!(
        err3.contains("too_many_arguments") || err3.contains("too many arguments"),
        "clippy hit must replay too_many_arguments warning:\n{err3}"
    );

    // Run 4: changing a `CLIPPY_*` env var must miss.
    let (run4, _) = scenario.build(
        &project,
        &["clippy", "--offline"],
        &[("CLIPPY_DISABLE_DOCS_LINKS", "1")],
    );
    let err4 = stderr_of(&run4);
    assert!(
        !logged(&err4, SERVED_LOCALLY, "clippy_cfg"),
        "setting CLIPPY_DISABLE_DOCS_LINKS must invalidate clippy-driver cache:\n{err4}"
    );
}

/// Issue #1879: a custom (non-clippy) `RUSTC_WORKSPACE_WRAPPER` must bypass
/// caching completely — no lookup, no store, and the wrapper executes on every
/// clean build.
#[cfg(unix)]
#[test]
fn custom_rustc_workspace_wrapper_bypasses_cache_completely() {
    use std::os::unix::fs::PermissionsExt as _;

    let scenario = Scenario::new();
    let project = scenario.project_dir("custom_wrap");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"custom_wrap\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(project.join("src/lib.rs"), "pub fn value() -> u32 { 7 }\n").unwrap();
    stow_setup_in(&project, scenario.cargo_home.path());

    let sentinel = scenario.root.path().join("wrapper-invocations.log");
    let wrapper = scenario.root.path().join("my-custom-workspace-wrapper.sh");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf 'invoked\\n' >> '{}'\nexec \"$@\"\n",
            sentinel.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let wrapper_str = wrapper.to_str().expect("utf8 wrapper path");

    let (run1, _) = scenario.build(
        &project,
        &["check", "--offline"],
        &[("RUSTC_WORKSPACE_WRAPPER", wrapper_str)],
    );
    let err1 = stderr_of(&run1);
    assert!(!logged(&err1, SERVED_LOCALLY, "custom_wrap"));
    let count1 = std::fs::read_to_string(&sentinel)
        .expect("wrapper ran on build 1")
        .lines()
        .count();
    assert!(count1 >= 1, "custom wrapper must execute on build 1");
    assert!(
        entries_for(&scenario.entries(), "custom_wrap").is_empty(),
        "custom RUSTC_WORKSPACE_WRAPPER unit must never be stored in local cache"
    );

    let (run2, _) = scenario.build(
        &project,
        &["check", "--offline"],
        &[("RUSTC_WORKSPACE_WRAPPER", wrapper_str)],
    );
    let err2 = stderr_of(&run2);
    assert!(
        !logged(&err2, SERVED_LOCALLY, "custom_wrap"),
        "custom RUSTC_WORKSPACE_WRAPPER must never hit cache:\n{err2}"
    );
    let count2 = std::fs::read_to_string(&sentinel)
        .expect("wrapper ran on build 2")
        .lines()
        .count();
    assert!(
        count2 > count1,
        "custom wrapper must execute again on build 2 (before={count1}, after={count2})"
    );
    assert!(
        entries_for(&scenario.entries(), "custom_wrap").is_empty(),
        "custom RUSTC_WORKSPACE_WRAPPER unit must still never be stored in local cache"
    );
}

fn run_built_bin(target: &Path, profile_dir: &str, bin_name: &str) -> String {
    let exe = target
        .join(profile_dir)
        .join(format!("{bin_name}{}", std::env::consts::EXE_SUFFIX));
    let output = std::process::Command::new(&exe)
        .output()
        .unwrap_or_else(|error| panic!("run built binary {}: {error}", exe.display()));
    assert!(
        output.status.success(),
        "built binary {} failed:\nstdout:\n{}\nstderr:\n{}",
        exe.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// Issue #1880: compiler-driven `rustc --emit=dep-info` input discovery tracks
/// out-of-package `include_str!("../...")` and `#[path = "../..."]` files,
/// invalidates both local cache and Cargo `.d` fingerprints on edits, and still
/// shares local cache hits across separate checkouts via relative normalization.
#[test]
fn out_of_package_include_str_and_path_attr_invalidate_and_hit_across_checkouts() {
    let scenario = Scenario::new();

    let setup_checkout = |checkout_name: &str, txt: &str, rs_val: u32| -> PathBuf {
        let base = scenario.project_dir(checkout_name);
        std::fs::write(base.join("shared.txt"), txt).unwrap();
        std::fs::write(
            base.join("shared.rs"),
            format!("pub fn external_num() -> u32 {{ {rs_val} }}\n"),
        )
        .unwrap();
        let pkg = base.join("pkg");
        std::fs::create_dir_all(pkg.join("src")).unwrap();
        std::fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"ext_inputs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            pkg.join("src/lib.rs"),
            "#[path = \"../../shared.rs\"]\nmod ext_mod;\n\
             pub fn message() -> String {\n\
                 format!(\"{}:{}\", include_str!(\"../../shared.txt\").trim(), ext_mod::external_num())\n\
             }\n",
        )
        .unwrap();
        std::fs::write(
            pkg.join("src/main.rs"),
            "fn main() { println!(\"{}\", ext_inputs::message()); }\n",
        )
        .unwrap();
        stow_setup_in(&pkg, scenario.cargo_home.path());
        pkg
    };

    let pkg_a = setup_checkout("checkout_a", "hello", 10);
    let (run1, target1) = scenario.build(
        &pkg_a,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(!logged(&stderr_of(&run1), SERVED_LOCALLY, "ext_inputs"));
    assert_eq!(run_built_bin(&target1, "debug", "ext_inputs"), "hello:10");

    // Identical separate checkout hits local cache across worktrees!
    let pkg_b = setup_checkout("checkout_b", "hello", 10);
    let (run2, target2) = scenario.build(
        &pkg_b,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        logged(&stderr_of(&run2), SERVED_LOCALLY, "ext_inputs"),
        "identical checkout with out-of-package inputs must hit local cache:\n{}",
        stderr_of(&run2)
    );
    assert_eq!(run_built_bin(&target2, "debug", "ext_inputs"), "hello:10");

    // Reusing target2 after cache hit with no edits stays fresh in Cargo.
    let run2_fresh = scenario.build_in_target(
        scenario.cache.path(),
        &pkg_b,
        &target2,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        !stderr_of(&run2_fresh).contains("Compiling ext_inputs"),
        "rebuilding unchanged checkout after hit must remain fresh:\n{}",
        stderr_of(&run2_fresh)
    );

    // Edit out-of-package `../shared.txt` and rebuild IN THE SAME target2:
    // `.d` dep-info must trigger Cargo rebuild AND stow must miss stale cache!
    std::fs::write(pkg_b.parent().unwrap().join("shared.txt"), "updated").unwrap();
    let run3 = scenario.build_in_target(
        scenario.cache.path(),
        &pkg_b,
        &target2,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        !logged(&stderr_of(&run3), SERVED_LOCALLY, "ext_inputs"),
        "editing out-of-package include_str! file must invalidate local cache:\n{}",
        stderr_of(&run3)
    );
    assert_eq!(run_built_bin(&target2, "debug", "ext_inputs"), "updated:10");

    // Edit out-of-package `#[path = "../../shared.rs"]` and build into a clean target dir:
    std::fs::write(
        pkg_b.parent().unwrap().join("shared.rs"),
        "pub fn external_num() -> u32 { 99 }\n",
    )
    .unwrap();
    let (run4, target4) = scenario.build(
        &pkg_b,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        !logged(&stderr_of(&run4), SERVED_LOCALLY, "ext_inputs"),
        "editing out-of-package #[path] module must invalidate local cache:\n{}",
        stderr_of(&run4)
    );
    assert_eq!(run_built_bin(&target4, "debug", "ext_inputs"), "updated:99");
}

/// Issue #1880: `src/target/mod.rs` and nested fixture directories containing a
/// `Cargo.toml` are discovered by `rustc --emit=dep-info` and invalidate the
/// local cache on edit (no longer skipped by heuristic directory filters).
#[test]
fn src_target_module_and_nested_fixture_cargo_toml_are_not_skipped() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("nested_inputs");
    std::fs::create_dir_all(project.join("src/target")).unwrap();
    std::fs::create_dir_all(project.join("fixtures/sub")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"nested_inputs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/target/mod.rs"),
        "pub fn val() -> &'static str { \"target-v1\" }\n",
    )
    .unwrap();
    // Nested fixture crate with its own `Cargo.toml`!
    std::fs::write(
        project.join("fixtures/sub/Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(project.join("fixtures/sub/data.txt"), "fixture-v1").unwrap();
    std::fs::write(
        project.join("src/lib.rs"),
        "mod target;\n\
         pub fn report() -> String {\n\
             format!(\"{}:{}\", target::val(), include_str!(\"../fixtures/sub/data.txt\").trim())\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/main.rs"),
        "fn main() { println!(\"{}\", nested_inputs::report()); }\n",
    )
    .unwrap();
    stow_setup_in(&project, scenario.cargo_home.path());

    let (run1, target1) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(!logged(&stderr_of(&run1), SERVED_LOCALLY, "nested_inputs"));
    assert_eq!(
        run_built_bin(&target1, "debug", "nested_inputs"),
        "target-v1:fixture-v1"
    );

    // Warm build hits local cache.
    let (run2, target2) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(logged(&stderr_of(&run2), SERVED_LOCALLY, "nested_inputs"));
    assert_eq!(
        run_built_bin(&target2, "debug", "nested_inputs"),
        "target-v1:fixture-v1"
    );

    // Edit `src/target/mod.rs` -> MUST MISS and produce updated output.
    std::fs::write(
        project.join("src/target/mod.rs"),
        "pub fn val() -> &'static str { \"target-v2\" }\n",
    )
    .unwrap();
    let (run3, target3) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        !logged(&stderr_of(&run3), SERVED_LOCALLY, "nested_inputs"),
        "editing src/target/mod.rs must invalidate local cache:\n{}",
        stderr_of(&run3)
    );
    assert_eq!(
        run_built_bin(&target3, "debug", "nested_inputs"),
        "target-v2:fixture-v1"
    );

    // Edit `fixtures/sub/data.txt` inside a directory with `Cargo.toml` -> MUST MISS!
    std::fs::write(project.join("fixtures/sub/data.txt"), "fixture-v2").unwrap();
    let (run4, target4) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        !logged(&stderr_of(&run4), SERVED_LOCALLY, "nested_inputs"),
        "editing file inside nested Cargo.toml fixture dir must invalidate local cache:\n{}",
        stderr_of(&run4)
    );
    assert_eq!(
        run_built_bin(&target4, "debug", "nested_inputs"),
        "target-v2:fixture-v2"
    );
}

/// Issue #1880: paths containing `#` in generated `.d` dep-info files must NOT
/// be escaped as `\#` (which breaks Cargo dep-info parsing and triggers
/// infinite rebuilds), and editing the `#`-named file must still invalidate.
#[test]
fn hash_character_in_dep_info_path_stays_fresh_and_invalidates_on_edit() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("dir#1").join("hash_pkg");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"hash_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(project.join("src/note#1.txt"), "hash-v1").unwrap();
    std::fs::write(
        project.join("src/lib.rs"),
        "pub fn note() -> &'static str { include_str!(\"note#1.txt\") }\n",
    )
    .unwrap();
    std::fs::write(
        project.join("src/main.rs"),
        "fn main() { println!(\"{}\", hash_pkg::note()); }\n",
    )
    .unwrap();
    stow_setup_in(&project, scenario.cargo_home.path());

    // Cold build stores artifact.
    let (run1, _) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(!logged(&stderr_of(&run1), SERVED_LOCALLY, "hash_pkg"));

    // Warm build into a fresh target dir hits local cache and writes `.d`.
    let (run2, target2) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        logged(&stderr_of(&run2), SERVED_LOCALLY, "hash_pkg"),
        "warm build with `#` in path must hit local cache:\n{}",
        stderr_of(&run2)
    );
    assert_eq!(run_built_bin(&target2, "debug", "hash_pkg"), "hash-v1");

    // Verify no `.d` file in target2 contains corrupted `\#`.
    let mut found_hash_dep = false;
    for entry in walkdir::WalkDir::new(&target2)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file()
            && entry.path().extension().and_then(|e| e.to_str()) == Some("d")
        {
            let content = std::fs::read_to_string(entry.path()).expect("read .d");
            assert!(
                !content.contains("\\#"),
                ".d file {} must not escape `#` as `\\#`:\n{content}",
                entry.path().display()
            );
            if content.contains("note#1.txt") {
                found_hash_dep = true;
            }
        }
    }
    assert!(
        found_hash_dep,
        "expected a `.d` file referencing note#1.txt"
    );

    // Re-running in the SAME target2 with no changes must stay fresh in Cargo!
    let run3 = scenario.build_in_target(
        scenario.cache.path(),
        &project,
        &target2,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        !stderr_of(&run3).contains("Compiling hash_pkg"),
        "path with `#` must not cause spurious Cargo rebuilds after cache hit:\n{}",
        stderr_of(&run3)
    );

    // Editing `note#1.txt` in the SAME target2 must invalidate Cargo & stow!
    std::fs::write(project.join("src/note#1.txt"), "hash-v2").unwrap();
    let run4 = scenario.build_in_target(
        scenario.cache.path(),
        &project,
        &target2,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        !logged(&stderr_of(&run4), SERVED_LOCALLY, "hash_pkg"),
        "editing `#`-named file must invalidate local cache:\n{}",
        stderr_of(&run4)
    );
    assert_eq!(run_built_bin(&target2, "debug", "hash_pkg"), "hash-v2");
}

/// Issue #1880: `OUT_DIR` codegen changes on a git dependency (same commit!)
/// must invalidate the local cache and never serve a stale `.rlib`.
#[test]
#[allow(clippy::literal_string_with_formatting_args)]
fn git_dependency_out_dir_codegen_changes_invalidate_local_cache() {
    let scenario = Scenario::new();
    let home = scenario.root.path().join("git-home");
    std::fs::create_dir_all(&home).unwrap();

    let repo = scenario.root.path().join("gen_git_repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"gen_git_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("build.rs"),
        "fn main() {\n\
             println!(\"cargo:rerun-if-env-changed=STOW_GEN_TOKEN\");\n\
             let tok = std::env::var(\"STOW_GEN_TOKEN\").unwrap_or_else(|_| \"default\".into());\n\
             let out = std::path::PathBuf::from(std::env::var(\"OUT_DIR\").unwrap());\n\
             std::fs::write(out.join(\"gen.rs\"), format!(\"pub fn token() -> &'static str {{ {tok:?} }}\\n\")).unwrap();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
    )
    .unwrap();
    let url = commit_git_repo(&repo, &home);

    let project = scenario.project_dir("git_out_consumer");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        format!(
            "[package]\nname = \"git_out_consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\ngen_git_dep = {{ git = \"{url}\" }}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        project.join("src/main.rs"),
        "fn main() { println!(\"{}\", gen_git_dep::token()); }\n",
    )
    .unwrap();
    cargo_fetch(&project, scenario.cargo_home.path());
    stow_setup_in(&project, scenario.cargo_home.path());

    // Build 1: STOW_GEN_TOKEN=alpha -> cold compile & store.
    let (run1, target1) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("STOW_GEN_TOKEN", "alpha")],
    );
    assert!(!logged(&stderr_of(&run1), SERVED_LOCALLY, "gen_git_dep"));
    assert_eq!(
        run_built_bin(&target1, "debug", "git_out_consumer"),
        "alpha"
    );

    // Build 2: same commit + STOW_GEN_TOKEN=alpha -> HIT local cache!
    let (run2, target2) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("STOW_GEN_TOKEN", "alpha")],
    );
    assert!(
        logged(&stderr_of(&run2), SERVED_LOCALLY, "gen_git_dep"),
        "identical git OUT_DIR codegen must hit local cache:\n{}",
        stderr_of(&run2)
    );
    assert_eq!(
        run_built_bin(&target2, "debug", "git_out_consumer"),
        "alpha"
    );

    // Build 3: SAME git commit, different STOW_GEN_TOKEN=beta -> MUST MISS!
    let (run3, target3) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("STOW_GEN_TOKEN", "beta")],
    );
    assert!(
        !logged(&stderr_of(&run3), SERVED_LOCALLY, "gen_git_dep"),
        "changed OUT_DIR generated file on git dep must invalidate local cache:\n{}",
        stderr_of(&run3)
    );
    assert_eq!(run_built_bin(&target3, "debug", "git_out_consumer"), "beta");

    // Build 4: back to STOW_GEN_TOKEN=alpha -> HIT cached alpha variant!
    let (run4, target4) = scenario.build(
        &project,
        &["build", "--offline"],
        &[("STOW_GEN_TOKEN", "alpha")],
    );
    assert!(
        logged(&stderr_of(&run4), SERVED_LOCALLY, "gen_git_dep"),
        "returning to earlier OUT_DIR variant must hit cached entry:\n{}",
        stderr_of(&run4)
    );
    assert_eq!(
        run_built_bin(&target4, "debug", "git_out_consumer"),
        "alpha"
    );
}

#[test]
fn expansion_must_match_the_library_that_was_actually_compiled() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("layout");
    let library = project.join("probe");
    std::fs::create_dir_all(library.join("src")).unwrap();
    std::fs::write(
        library.join("Cargo.toml"),
        include_str!("fixtures/manifest-proc-macro/Cargo.toml"),
    )
    .unwrap();
    std::fs::write(
        library.join("src/lib.rs"),
        include_str!("fixtures/cache-inputs/expansion.rs"),
    )
    .unwrap();
    write_project(
        &project,
        scenario.cargo_home.path(),
        "layout",
        r#"manifest-probe = { path = "probe" }"#,
        "",
    );
    std::fs::write(
        project.join("src/lib.rs"),
        include_str!("fixtures/cache-inputs/layout.rs"),
    )
    .unwrap();
    std::fs::write(
        project.join("src/main.rs"),
        r#"fn main() { println!("{}", layout::record_size()); }"#,
    )
    .unwrap();

    let build = |mode: &str, expected: &str, hit: bool| {
        let (output, target) = scenario.build(
            &project,
            &["build", "--offline"],
            &[("CARGO_INCREMENTAL", "0"), ("EXPANSION_LAYOUT", mode)],
        );
        let log = stderr_of(&output);
        assert_eq!(run_built_bin(&target, "debug", "layout"), expected);
        assert_eq!(logged(&log, SERVED_LOCALLY, "layout"), hit, "{log}");
    };
    // Warm a key which a redirected probe would match. The command
    // Cargo actually ran must see the normal layout on cold and warm builds.
    build("packed", "5", false);
    build("changing", "8", false);
    build("changing", "8", false);
    build("natural", "8", false);
    build("natural", "8", true);
    build("changing", "8", true);
    build("packed", "5", true);
    let (failed, _) = scenario.run_unchecked(
        &project,
        &["build", "--offline"],
        &[("CARGO_INCREMENTAL", "0"), ("EXPANSION_LAYOUT", "invalid")],
    );
    assert!(!failed.status.success());
    assert!(stderr_of(&failed).contains("invalid layout"));
}

#[test]
fn local_expansion_evidence_separates_runtime_and_compile_time_randomness() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("randomness");
    write_project(
        &project,
        scenario.cargo_home.path(),
        "randomness",
        r#"ahash = { version = "=0.8.15", default-features = false, features = ["compile-time-rng", "std"] }"#,
        r#"[features]
runtime = ["ahash/runtime-rng"]"#,
    );
    let build = |args: &[&str]| {
        let (output, _) = scenario.build(&project, args, &[("CARGO_INCREMENTAL", "0")]);
        stderr_of(&output)
    };
    let kinds = || {
        let entries = stored_entries(scenario.cache.path());
        entries_for(&entries, "ahash")
            .into_iter()
            .map(|entry| {
                serde_json::from_str::<stow_types::artifact::ArtifactKind>(&entry.kind_json)
                    .unwrap()
            })
            .collect::<Vec<_>>()
    };
    for warm in [false, true] {
        let log = build(&["build", "--offline"]);
        assert!(!logged(&log, SERVED_LOCALLY, "ahash"), "{log}");
        assert_eq!(
            kinds(),
            [stow_types::artifact::ArtifactKind::BuildScript],
            "{log}"
        );
        assert!(log.contains("macro expansion did not repeat"), "{log}");
        if warm {
            assert!(logged(&log, SERVED_LOCALLY, "cfg_if"), "{log}");
        }
    }
    let runtime = &["build", "--offline", "--features", "runtime"];
    build(runtime);
    let log = build(runtime);
    assert!(logged(&log, SERVED_LOCALLY, "ahash"), "{log}");
    assert!(kinds().contains(&stow_types::artifact::ArtifactKind::Rlib));
}

#[test]
fn reexported_macro_rediscovers_directory_members() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("embedded");
    write_project(
        &project,
        scenario.cargo_home.path(),
        "embedded",
        "include_dir = \"=0.7.4\"",
        "",
    );
    let assets = project.join("assets");
    std::fs::create_dir(&assets).unwrap();
    std::fs::write(
        project.join("src/lib.rs"),
        include_str!("fixtures/cache-inputs/assets.rs"),
    )
    .unwrap();
    std::fs::write(
        project.join("src/main.rs"),
        "fn main() { println!(\"{}\", embedded::count()); }",
    )
    .unwrap();
    let check = |count: &str, hit: bool| {
        let (output, target) = scenario.build(
            &project,
            &["build", "--offline"],
            &[("CARGO_INCREMENTAL", "0")],
        );
        assert_eq!(run_built_bin(&target, "debug", "embedded"), count);
        let log = stderr_of(&output);
        assert_eq!(logged(&log, SERVED_LOCALLY, "embedded"), hit, "{log}");
    };
    check("0", false);
    check("0", true);
    std::fs::create_dir(assets.join("icons")).unwrap();
    check("1", false);
    check("1", true);
    std::fs::remove_dir(assets.join("icons")).unwrap();
    check("0", true);
    std::fs::write(assets.join("index.html"), "one").unwrap();
    check("1", false);
    std::fs::write(assets.join("app.js"), "two").unwrap();
    check("2", false);
    check("2", true);
    std::fs::remove_file(assets.join("app.js")).unwrap();
    check("1", true);
}

#[test]
fn reexported_macro_observes_metadata_without_a_content_change() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("timestamps");
    write_project(
        &project,
        scenario.cargo_home.path(),
        "timestamps",
        r#"include_dir = { version = "=0.7.4", features = ["metadata"] }"#,
        "",
    );
    std::fs::create_dir(project.join("assets")).unwrap();
    let input = std::fs::File::create(project.join("assets/index.html")).unwrap();
    std::fs::write(
        project.join("src/lib.rs"),
        include_str!("fixtures/cache-inputs/asset_metadata.rs"),
    )
    .unwrap();
    std::fs::write(
        project.join("src/main.rs"),
        r#"fn main() { println!("{}", timestamps::modified()); }"#,
    )
    .unwrap();
    for seconds in [1_700_000_000, 1_700_100_000] {
        input
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(seconds))
            .unwrap();
        let (output, target) = scenario.build(
            &project,
            &["build", "--offline"],
            &[("CARGO_INCREMENTAL", "0")],
        );
        assert_eq!(
            run_built_bin(&target, "debug", "timestamps"),
            seconds.to_string()
        );
        assert!(!logged(&stderr_of(&output), SERVED_LOCALLY, "timestamps"));
    }
}

#[test]
fn moving_a_path_dependency_updates_file_macro() {
    let scenario = Scenario::new();
    let project = scenario.project_dir("paths");
    let old = project.join("old");
    std::fs::create_dir_all(old.join("src")).unwrap();
    std::fs::write(
        old.join("Cargo.toml"),
        include_str!("fixtures/cache-inputs/path.toml"),
    )
    .unwrap();
    std::fs::write(
        old.join("src/lib.rs"),
        "pub fn source() -> &'static str { file!() }",
    )
    .unwrap();
    write_project(
        &project,
        scenario.cargo_home.path(),
        "paths",
        "source = { path = \"old\" }",
        "[workspace]",
    );
    std::fs::write(
        project.join("src/main.rs"),
        "fn main() { println!(\"{}\", source::source()); }",
    )
    .unwrap();
    let check = |expected: &str, hit: bool| {
        let (output, target) = scenario.build(
            &project,
            &["build", "--offline"],
            &[("CARGO_INCREMENTAL", "0")],
        );
        let actual = run_built_bin(&target, "debug", "paths");
        assert!(Path::new(&actual).ends_with(expected), "{actual}");
        let log = stderr_of(&output);
        assert_eq!(logged(&log, SERVED_LOCALLY, "source"), hit, "{log}");
    };
    check("old/src/lib.rs", false);
    std::fs::rename(old, project.join("new")).unwrap();
    let manifest = project.join("Cargo.toml");
    let contents = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(manifest, contents.replace("\"old\"", "\"new\"")).unwrap();
    check("new/src/lib.rs", false);
    check("new/src/lib.rs", true);
}

/// Issue #1880: modifying a native static archive linked via
/// `-l static:+bundle=<name>` invalidates the local cache and produces the
/// updated linked symbol in the consumer binary.
#[test]
fn bundled_static_lib_archive_modification_invalidates_local_cache() {
    check_static_archive(false);
}

#[test]
fn verbatim_static_archive_replacement_and_removal_invalidate_local_cache() {
    check_static_archive(true);
}

fn build_native_archive(native_dir: &Path, verbatim: bool, val: i32) {
    let native_src = native_dir.join("native.rs");
    std::fs::write(&native_src, include_str!("fixtures/cache-inputs/native.rs")).unwrap();
    let mut compiler = std::process::Command::new("rustc");
    compiler.env("STOW_TEST_NATIVE_VALUE", val.to_string());
    if verbatim {
        compiler.arg("-o").arg(native_dir.join("Catalog"));
    } else {
        compiler.arg("--out-dir").arg(native_dir);
    }
    let status = compiler
        .args([
            "--crate-name",
            "stow_native",
            "--crate-type",
            "staticlib",
            "--edition=2024",
            native_src.to_str().unwrap(),
        ])
        .status()
        .expect("compile staticlib");
    assert!(status.success(), "rustc staticlib compilation failed");
}

#[cfg(unix)]
#[test]
fn forwarded_library_search_does_not_restore_a_stale_cdylib() {
    let scenario = Scenario::new();
    let native = scenario.project_dir("native");
    let project = scenario.project_dir("forwarded");
    std::fs::create_dir(project.join("src")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        include_str!("fixtures/cache-inputs/forwarded.toml"),
    )
    .unwrap();
    std::fs::write(
        project.join("src/lib.rs"),
        include_str!("fixtures/cache-inputs/forwarded.rs"),
    )
    .unwrap();
    stow_setup_in(&project, scenario.cargo_home.path());
    let flags = format!(
        "-Clink-arg=-L{}\x1f-Clink-arg=-lstow_native",
        native.display()
    );
    for value in [21, 38] {
        build_native_archive(&native, false, value);
        let (output, target) = scenario.build(
            &project,
            &["build", "--offline"],
            &[("CARGO_ENCODED_RUSTFLAGS", &flags)],
        );
        let log = stderr_of(&output);
        assert!(!logged(&log, SERVED_LOCALLY, "forwarded"), "{log}");
        let lib_dir = target.join("debug");
        let consumer = target.join("consumer");
        let mut compiler = std::process::Command::new("rustc");
        if cfg!(target_os = "linux") {
            compiler.args(["-C", stow_types::rustc::MOLD_LINK_ARG]);
        }
        let status = compiler
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/cache-inputs/consumer.rs"),
            )
            .arg("-L")
            .arg(&lib_dir)
            .arg("-o")
            .arg(&consumer)
            .status()
            .unwrap();
        assert!(status.success());
        let loader_path = if cfg!(target_os = "macos") {
            "DYLD_LIBRARY_PATH"
        } else {
            "LD_LIBRARY_PATH"
        };
        let status = std::process::Command::new(consumer)
            .env(loader_path, &lib_dir)
            .arg(value.to_string())
            .status()
            .unwrap();
        assert!(status.success(), "expected the newly linked value {value}");
    }
}

fn check_static_archive(verbatim: bool) {
    let scenario = Scenario::new();
    let native_dir = scenario.project_dir("native_libs");
    build_native_archive(&native_dir, verbatim, 111);

    let project = scenario.project_dir("static_bundle_ws");
    std::fs::create_dir_all(project.join("bundled_dep/src")).unwrap();
    std::fs::create_dir_all(project.join("app/src")).unwrap();
    std::fs::write(
        project.join("Cargo.toml"),
        "[workspace]\nmembers = [\"bundled_dep\", \"app\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        project.join("bundled_dep/Cargo.toml"),
        "[package]\nname = \"bundled_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let build = include_str!("fixtures/cache-inputs/native-build.rs");
    std::fs::write(project.join("bundled_dep/build.rs"), build).unwrap();
    let source = include_str!("fixtures/cache-inputs/link.rs");
    std::fs::write(project.join("bundled_dep/src/lib.rs"), source).unwrap();
    let env = [
        ("CARGO_INCREMENTAL", "0"),
        ("NATIVE_PATH", native_dir.to_str().unwrap()),
        ("VERBATIM", if verbatim { "1" } else { "0" }),
    ];
    std::fs::write(
        project.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nbundled_dep = { path = \"../bundled_dep\" }\n",
    )
    .unwrap();
    std::fs::write(
        project.join("app/src/main.rs"),
        "fn main() { println!(\"{}\", bundled_dep::value()); }\n",
    )
    .unwrap();
    stow_setup_in(&project, scenario.cargo_home.path());

    // Build 1: cold compile -> outputs 111.
    let (run1, target1) = scenario.build(&project, &["build", "--offline"], &env);
    assert!(!logged(&stderr_of(&run1), SERVED_LOCALLY, "bundled_dep"));
    assert_eq!(run_built_bin(&target1, "debug", "app"), "111");

    // Build 2: clean target dir, unchanged static archive -> HIT!
    let (run2, target2) = scenario.build(&project, &["build", "--offline"], &env);
    assert!(
        logged(&stderr_of(&run2), SERVED_LOCALLY, "bundled_dep"),
        "unchanged bundled staticlib must hit local cache:\n{}",
        stderr_of(&run2)
    );
    assert_eq!(run_built_bin(&target2, "debug", "app"), "111");

    // Replace the static archive bytes with a new return value -> MUST MISS!
    build_native_archive(&native_dir, verbatim, 222);
    let (run3, target3) = scenario.build(&project, &["build", "--offline"], &env);
    assert!(
        !logged(&stderr_of(&run3), SERVED_LOCALLY, "bundled_dep"),
        "modified bundled staticlib archive must invalidate local cache:\n{}",
        stderr_of(&run3)
    );
    assert_eq!(run_built_bin(&target3, "debug", "app"), "222");
    if verbatim {
        std::fs::remove_file(native_dir.join("Catalog")).unwrap();
        let (output, _) = scenario.run_unchecked(&project, &["build", "--offline"], &env);
        assert!(!output.status.success());
        assert!(
            stderr_of(&output).contains("Catalog"),
            "{}",
            stderr_of(&output)
        );
    }
}

/// Issue #1880: a proc-macro reading `CARGO_PKG_*` via `std::env::var` (without
/// `env!` / `# env-dep:`) still invalidates the consumer's local cache when
/// `Cargo.toml` metadata changes.
#[test]
#[allow(clippy::literal_string_with_formatting_args)]
fn proc_macro_reading_cargo_pkg_env_invalidates_local_cache() {
    let scenario = Scenario::new();
    let ws = scenario.project_dir("pm_cargo_env");
    std::fs::create_dir_all(ws.join("pm/src")).unwrap();
    std::fs::create_dir_all(ws.join("consumer/src")).unwrap();
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"pm\", \"consumer\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("pm/Cargo.toml"),
        "[package]\nname = \"pm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [lib]\nproc-macro = true\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("pm/src/lib.rs"),
        "extern crate proc_macro;\n\
         use proc_macro::TokenStream;\n\n\
         #[proc_macro]\n\
         pub fn pkg_desc(_input: TokenStream) -> TokenStream {\n\
             let desc = std::env::var(\"CARGO_PKG_DESCRIPTION\").unwrap_or_default();\n\
             format!(\"{desc:?}\").parse().unwrap()\n\
         }\n",
    )
    .unwrap();

    let write_consumer_manifest = |desc: &str| {
        std::fs::write(
            ws.join("consumer/Cargo.toml"),
            format!(
                "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 description = \"{desc}\"\n\n\
                 [dependencies]\npm = {{ path = \"../pm\" }}\n"
            ),
        )
        .unwrap();
    };
    write_consumer_manifest("alpha-description");
    std::fs::write(
        ws.join("consumer/src/lib.rs"),
        "pub fn desc() -> &'static str { pm::pkg_desc!() }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("consumer/src/main.rs"),
        "fn main() { println!(\"{}\", consumer::desc()); }\n",
    )
    .unwrap();
    stow_setup_in(&ws, scenario.cargo_home.path());

    // Build 1: cold compile (`-p consumer` builds `pm` as a host proc-macro dependency).
    let (run1, target1) = scenario.build(
        &ws,
        &["build", "--offline", "-p", "consumer"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(!logged(&stderr_of(&run1), SERVED_LOCALLY, "consumer"));
    assert_eq!(
        run_built_bin(&target1, "debug", "consumer"),
        "alpha-description"
    );

    // Build 2: clean target dir, same Cargo.toml description -> HIT!
    let (run2, target2) = scenario.build(
        &ws,
        &["build", "--offline", "-p", "consumer"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        logged(&stderr_of(&run2), SERVED_LOCALLY, "consumer"),
        "unchanged proc-macro consumer must hit local cache:\n{}",
        stderr_of(&run2)
    );
    assert_eq!(
        run_built_bin(&target2, "debug", "consumer"),
        "alpha-description"
    );

    // Change only `description` in consumer/Cargo.toml (`src/lib.rs` untouched!) -> MUST MISS!
    write_consumer_manifest("beta-description");
    let (run3, target3) = scenario.build(
        &ws,
        &["build", "--offline", "-p", "consumer"],
        &[("CARGO_INCREMENTAL", "0")],
    );
    assert!(
        !logged(&stderr_of(&run3), SERVED_LOCALLY, "consumer"),
        "changing CARGO_PKG_DESCRIPTION read by proc-macro must invalidate local cache:\n{}",
        stderr_of(&run3)
    );
    assert_eq!(
        run_built_bin(&target3, "debug", "consumer"),
        "beta-description"
    );
}

/// Issue #1880: on macOS, Rust `dylib` artifacts bake `LC_ID_DYLIB` from
/// `--out-dir` and `extra-filename` (unless `-C rpath` / `-install_name` is
/// passed). Release `dylib` builds (no unpacked/packed split-debuginfo sidecars)
/// hit in the same target dir, miss when non-rpath `out_dir` changes so runtime
/// execution never fails with `dyld: Library not loaded`, hit across clean
/// target dirs under `-C rpath`, and fail closed on debug builds with split
/// debuginfo sidecars.
#[cfg(target_os = "macos")]
#[test]
#[allow(clippy::too_many_lines)]
fn macos_dylib_runtime_loading_and_rpath_cache_behavior() {
    let scenario = Scenario::new();
    let ws = scenario.project_dir("macos_dylib_ws");
    std::fs::create_dir_all(ws.join("dyn_dep/src")).unwrap();
    std::fs::create_dir_all(ws.join("dyn_app/src")).unwrap();
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"dyn_dep\", \"dyn_app\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("dyn_dep/Cargo.toml"),
        "[package]\nname = \"dyn_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [lib]\ncrate-type = [\"dylib\"]\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("dyn_dep/src/lib.rs"),
        "pub fn greeting() -> u32 { 4242 }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("dyn_app/Cargo.toml"),
        "[package]\nname = \"dyn_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ndyn_dep = { path = \"../dyn_dep\" }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("dyn_app/src/main.rs"),
        "fn main() { println!(\"{}\", dyn_dep::greeting()); }\n",
    )
    .unwrap();
    stow_setup_in(&ws, scenario.cargo_home.path());

    let sysroot_libdir = String::from_utf8(
        std::process::Command::new("rustc")
            .args(["--print", "target-libdir"])
            .output()
            .expect("rustc --print target-libdir")
            .stdout,
    )
    .expect("utf8 target-libdir")
    .trim()
    .to_owned();

    let run_dyn_app = |target: &Path, profile_dir: &str, include_profile_dir: bool| -> String {
        let exe = target.join(profile_dir).join("dyn_app");
        let fallback = if include_profile_dir {
            format!("{}:{sysroot_libdir}", target.join(profile_dir).display())
        } else {
            sysroot_libdir.clone()
        };
        let output = std::process::Command::new(&exe)
            .env("DYLD_FALLBACK_LIBRARY_PATH", fallback)
            .output()
            .unwrap_or_else(|error| panic!("run {}: {error}", exe.display()));
        assert!(
            output.status.success(),
            "built macOS dylib consumer {} failed:\nstdout:\n{}\nstderr:\n{}",
            exe.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    };

    // 1. Release build (no debuginfo -> no Apple split-debuginfo sidecars) in target_a.
    let target_a = scenario.root.path().join("target-dylib-a");
    let run1 = scenario.build_in_target(
        scenario.cache.path(),
        &ws,
        &target_a,
        &["build", "--release", "--offline"],
        &[
            ("CARGO_INCREMENTAL", "0"),
            ("RUSTFLAGS", "-C prefer-dynamic"),
        ],
    );
    assert!(!logged(&stderr_of(&run1), SERVED_LOCALLY, "dyn_dep"));
    assert_eq!(run_dyn_app(&target_a, "release", false), "4242");

    // 2. Clean target_a and rebuild in the SAME target_a -> HITS local cache and executes cleanly!
    std::fs::remove_dir_all(&target_a).unwrap();
    let run2 = scenario.build_in_target(
        scenario.cache.path(),
        &ws,
        &target_a,
        &["build", "--release", "--offline"],
        &[
            ("CARGO_INCREMENTAL", "0"),
            ("RUSTFLAGS", "-C prefer-dynamic"),
        ],
    );
    assert!(
        logged(&stderr_of(&run2), SERVED_LOCALLY, "dyn_dep"),
        "same-target clean rebuild of release macOS dylib must hit local cache:\n{}",
        stderr_of(&run2)
    );
    assert_eq!(run_dyn_app(&target_a, "release", false), "4242");

    // 3. Build in a DIFFERENT target_b (without `-C rpath`) -> MUST MISS so `LC_ID_DYLIB`
    // points to target_b, NOT target_a! Deleting target_a afterwards proves runtime loading
    // does not depend on target_a and never fails with `dyld: Library not loaded`.
    let target_b = scenario.root.path().join("target-dylib-b");
    let run3 = scenario.build_in_target(
        scenario.cache.path(),
        &ws,
        &target_b,
        &["build", "--release", "--offline"],
        &[
            ("CARGO_INCREMENTAL", "0"),
            ("RUSTFLAGS", "-C prefer-dynamic"),
        ],
    );
    assert!(
        !logged(&stderr_of(&run3), SERVED_LOCALLY, "dyn_dep"),
        "non-rpath macOS dylib in a different out_dir must miss instead of serving stale LC_ID_DYLIB:\n{}",
        stderr_of(&run3)
    );
    std::fs::remove_dir_all(&target_a).unwrap();
    assert_eq!(run_dyn_app(&target_b, "release", false), "4242");

    // 4. With `-C rpath`, `LC_ID_DYLIB` is `@rpath/libdyn_dep.dylib`, so a
    // second clean target dir HITS local cache and executes even after the first target dir is deleted!
    let target_r1 = scenario.root.path().join("target-dylib-rpath-1");
    let run4 = scenario.build_in_target(
        scenario.cache.path(),
        &ws,
        &target_r1,
        &["build", "--release", "--offline"],
        &[
            ("CARGO_INCREMENTAL", "0"),
            ("RUSTFLAGS", "-C prefer-dynamic -C rpath"),
        ],
    );
    assert!(!logged(&stderr_of(&run4), SERVED_LOCALLY, "dyn_dep"));
    assert_eq!(run_dyn_app(&target_r1, "release", true), "4242");

    let target_r2 = scenario.root.path().join("target-dylib-rpath-2");
    let run5 = scenario.build_in_target(
        scenario.cache.path(),
        &ws,
        &target_r2,
        &["build", "--release", "--offline"],
        &[
            ("CARGO_INCREMENTAL", "0"),
            ("RUSTFLAGS", "-C prefer-dynamic -C rpath"),
        ],
    );
    assert!(
        logged(&stderr_of(&run5), SERVED_LOCALLY, "dyn_dep"),
        "-C rpath macOS dylib must hit across target dirs when extra_filename matches:\n{}",
        stderr_of(&run5)
    );
    std::fs::remove_dir_all(&target_r1).unwrap();
    assert_eq!(run_dyn_app(&target_r2, "release", true), "4242");

    // 5. Dev profile (with default macOS `-C debuginfo=2 -C split-debuginfo=unpacked`):
    // Apple dylib with split-debuginfo sidecars must fail closed (never stored/served).
    let (dev1, dev_target1) = scenario.build(
        &ws,
        &["build", "--offline"],
        &[
            ("CARGO_INCREMENTAL", "0"),
            ("RUSTFLAGS", "-C prefer-dynamic"),
        ],
    );
    assert!(!logged(&stderr_of(&dev1), SERVED_LOCALLY, "dyn_dep"));
    assert_eq!(run_dyn_app(&dev_target1, "debug", false), "4242");
    let (dev2, dev_target2) = scenario.build(
        &ws,
        &["build", "--offline"],
        &[
            ("CARGO_INCREMENTAL", "0"),
            ("RUSTFLAGS", "-C prefer-dynamic"),
        ],
    );
    assert!(
        !logged(&stderr_of(&dev2), SERVED_LOCALLY, "dyn_dep"),
        "Apple dylib with split-debuginfo=unpacked sidecars must fail closed and bypass cache:\n{}",
        stderr_of(&dev2)
    );
    assert_eq!(run_dyn_app(&dev_target2, "debug", false), "4242");
}
