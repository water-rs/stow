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
    journal_files, recording_edge, resolved_packages, rustc_host_and_release, seed_index_slice,
    stored_entries, stow_build_in_with_env, stow_setup_in,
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
        let (host, release) = rustc_host_and_release();
        let resolved = resolved_packages(project, self.cargo_home.path());
        seed_index_slice(cache.path(), &host, &release, entries, &resolved);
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
    let (first_build, first_target) = scenario.build(&project_a, &["build", "--offline"], &[]);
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
    let (second_build, second_target) = scenario.build(&project_b, &["build", "--offline"], &[]);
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
    let (edited_build, edited_target) = scenario.build(&project_b, &["build", "--offline"], &[]);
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
    let (repeat_build, repeat_target) = scenario.build(&project_b, &["build", "--offline"], &[]);
    let repeat_stderr = stderr_of(&repeat_build);
    for package in ["pathdep", "member"] {
        assert!(
            logged(&repeat_stderr, SERVED_LOCALLY, package),
            "{package} did not hit local/ on repeat after edit:\n{repeat_stderr}"
        );
    }

    let (_remote, remote_target) = scenario.remote_index_build(&project_b, &after_edit, &[]);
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
