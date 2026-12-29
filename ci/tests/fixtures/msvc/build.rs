use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

// Compare the shell used by MSBuild Exec against a file in each
// sandbox-owned directory. Keep the original CMake failure authoritative.
fn shell_probe() -> String {
    let mut results = Vec::new();
    let shell = |arg: &std::ffi::OsStr| {
        Command::new("cmd.exe")
            .args(["/Q", "/D", "/C"])
            .arg(arg)
            .output()
    };
    results.push(format!("inline: {:?}", shell("echo ready".as_ref())));
    for key in ["TEMP", "TMP", "OUT_DIR", "CARGO_TARGET_DIR"] {
        let Some(value) = env::var_os(key) else {
            continue;
        };
        let dir = PathBuf::from(value).join(format!("probe-{key}"));
        let check = || -> std::io::Result<_> {
            fs::create_dir_all(&dir)?;
            let file = dir.join("probe.exec.cmd");
            fs::write(&file, "setlocal\r\necho ready\r\nexit /b 0\r\n")?;
            let read = fs::read(&file)?.len();
            let output = shell(file.as_os_str());
            let relative = Command::new("cmd.exe")
                .args(["/Q", "/D", "/C", "probe.exec.cmd"])
                .current_dir(&dir)
                .output();
            Ok((read, output, relative))
        };
        results.push(format!("{key} {}: {:?}", dir.display(), check()));
    }
    results.join("\n")
}

fn run(command: &mut Command) {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("run {command:?}: {error}"));
    assert!(
        output.status.success(),
        "{command:?} failed:\nstderr: {}\nstdout: {}\n{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout),
        shell_probe(),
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
    let configure = |build: &std::path::Path| {
        let mut command = Command::new("cmake");
        command
            .args(["-S", ".", "-B"])
            .arg(build)
            .arg("-G")
            .arg(&name)
            .args(["-A", "ARM64", "-Thost=x64"]);
        command
    };
    let initial = configure(&build).output().expect("run CMake");
    if !initial.status.success() {
        let temp = out.join("command-temp");
        fs::create_dir_all(&temp).expect("create test temp");
        let control = configure(&out.join("cmake-control"))
            .env("TEMP", &temp)
            .env("TMP", &temp)
            .output()
            .expect("run CMake control");
        panic!(
            "{}\nCMake with target scratch: {control:?}\nCMake with container scratch: {initial:?}",
            shell_probe()
        );
    }
    run(&mut configure(&build));
    run(Command::new("cmake")
        .arg("--build")
        .arg(&build)
        .args(["--config", "Debug", "--target", "probe"]));
    let compiled = fs::read_to_string(build.join("Debug-object")).expect("CMake object path");
    fs::copy(compiled, probe.with_file_name("cmake.obj")).expect("copy the CMake probe object");
    fs::copy(build.join("instance"), probe.with_file_name("instance"))
        .expect("copy the sandbox instance");
}
