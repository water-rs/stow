use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn run(command: &mut Command) {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("run {command:?}: {error}"));
    assert!(
        output.status.success(),
        "{command:?} failed:\nstderr: {}\nstdout: {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout),
    );
}

fn main() {
    let target = env::var("TARGET").expect("TARGET");
    let generator =
        find_msvc_tools::find_vs_version().expect("detect the sandbox Visual Studio generator");
    assert_eq!(
        format!("{generator:?}"),
        env::var("STOW_PROBE_GENERATOR").expect("host generator")
    );
    let mut compiler = find_msvc_tools::find_tool(&target, "cl.exe")
        .unwrap_or_else(|| panic!("no cl.exe found for {target}"))
        .to_command();
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let object = out.join("probe.obj");
    run(compiler
        .args(["/nologo", "/c", "probe.c"])
        .arg(format!("/Fo{}", object.display())));
    let probe = PathBuf::from(env::var_os("STOW_PROBE_OBJECT").expect("probe destination"));
    fs::copy(object, &probe).expect("copy the compiler's probe object");

    // Pass -G explicitly as cmake-rs does. Finding the generator by version
    // does not establish that CMake can locate the installed instance.
    let build = out.join("cmake");
    let name = env::var_os("STOW_PROBE_CMAKE_GENERATOR").expect("host CMake generator");
    // Reconfigure the same build tree to exercise the cached selection.
    let mut configure = Command::new("cmake");
    configure
        .args(["-S", ".", "-B"])
        .arg(&build)
        .arg("-G")
        .arg(name)
        .args(["-A", "ARM64", "-Thost=x64"]);
    for pass in 1..=2 {
        let output = configure.output().expect("run CMake");
        if !output.status.success() {
            // CMake reports only that the compiler could not be found.
            // The actual compiler identification project's build failure
            // is in the scratch tree, which the test removes on exit.
            let log = fs::read_to_string(build.join("CMakeFiles/CMakeConfigureLog.yaml"))
                .unwrap_or_else(|error| format!("read configure log: {error}"));
            panic!("CMake configure pass {pass} failed: {output:?}\n{log}");
        }
    }
    run(Command::new("cmake")
        .arg("--build")
        .arg(&build)
        .args(["--config", "Debug", "--target", "probe"]));
    let compiled = fs::read_to_string(build.join("Debug-object")).expect("CMake object path");
    fs::copy(compiled, probe.with_file_name("cmake.obj")).expect("copy the CMake probe object");
    fs::copy(build.join("instance"), probe.with_file_name("instance"))
        .expect("copy the sandbox instance");
}
