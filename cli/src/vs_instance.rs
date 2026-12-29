//! Supply `CMake`'s documented path,version=... instance selection. The
//! version comes from Setup on the host, never from a toolset directory.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use askama::Template;
use stow_types::error::{Context, Result};
use stow_types::stow_error;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Installation {
    installation_path: PathBuf,
    installation_version: String,
}

#[derive(Template)]
#[template(path = "vs_instance.cmake", escape = "none")]
struct Toolchain<'a> {
    root: &'a str,
    major: &'a str,
    version: &'a str,
}

fn explicit(env: impl Fn(&str) -> Option<OsString>) -> bool {
    env("CMAKE_TOOLCHAIN_FILE").is_some()
        || env("CMAKE_GENERATOR_INSTANCE").is_some()
        || env("CMAKE_GENERATOR")
            .is_some_and(|name| !name.to_string_lossy().starts_with("Visual Studio "))
}

#[cfg(windows)]
pub fn toolchain(env: &[(OsString, OsString)]) -> Result<Option<PathBuf>> {
    if explicit(|name| std::env::var_os(name)) {
        return Ok(None);
    }
    let Some(root) = env
        .iter()
        .find(|(name, _)| stow_types::env_name::eq(name, "VSINSTALLDIR"))
        .map(|(_, path)| path.clone())
        .or_else(|| std::env::var_os("VSINSTALLDIR"))
    else {
        return Ok(None);
    };
    // vswhere ships with Visual Studio Installer. Query all products,
    // including standalone Build Tools and preview installations.
    let program_files = std::env::var_os("ProgramFiles(x86)")
        .ok_or_else(|| stow_error!("missing ProgramFiles(x86)"))?;
    let vswhere =
        PathBuf::from(program_files).join(r"Microsoft Visual Studio\Installer\vswhere.exe");
    let result = std::process::Command::new(&vswhere)
        .args(["-products", "*", "-prerelease", "-format", "json", "-utf8"])
        .output()
        .wrap_err_with(|| format!("run {}", vswhere.display()))?;
    if !result.status.success() {
        return Err(stow_error!(
            "Visual Studio instance lookup failed ({}): {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        ));
    }
    let template = select(&root, &result.stdout)?;
    Ok(Some(install(&crate::config::tools_dir()?, &template)?))
}

fn select(root: &OsStr, bytes: &[u8]) -> Result<String> {
    let instances: Vec<Installation> =
        serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))?;
    let selected = Path::new(root).canonicalize()?;
    for instance in instances {
        if instance.installation_path.canonicalize()? != selected {
            continue;
        }
        let path = instance
            .installation_path
            .to_str()
            .ok_or_else(|| stow_error!("invalid Visual Studio installation path"))?
            .replace('\\', "/");
        if path.contains("]==]") || path.contains([',', ';', '\n', '\r']) {
            return Err(stow_error!(
                "Visual Studio path cannot be represented as a CMake instance: {path}"
            ));
        }
        let version = &instance.installation_version;
        let fields: Vec<_> = version.split('.').collect();
        if fields.len() != 4
            || fields
                .iter()
                .any(|value| value.is_empty() || !value.bytes().all(|ch| ch.is_ascii_digit()))
        {
            return Err(stow_error!(
                "invalid Visual Studio installation version {version}"
            ));
        }
        return Toolchain {
            root: path.trim_end_matches('/'),
            major: fields[0],
            version,
        }
        .render()
        .wrap_err("render Visual Studio instance");
    }
    Err(stow_error!(
        "Visual Studio Setup did not report {}",
        Path::new(root).display()
    ))
}

// Stable across builds. Changing installations cannot repoint the
// toolchain file a concurrent build has already opened.
fn install(tools: &Path, content: &str) -> Result<PathBuf> {
    use std::io::Write as _;
    let path = tools.join(format!(
        "vs-{}.cmake",
        blake3::hash(content.as_bytes()).to_hex()
    ));
    if !path.try_exists()? {
        std::fs::create_dir_all(tools)?;
        let mut file = tempfile::NamedTempFile::new_in(tools)?;
        file.write_all(content.as_bytes())?;
        if let Err(e) = file.persist_noclobber(&path)
            && e.error.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(e.error.into());
        }
    }
    if std::fs::read(&path)? != content.as_bytes() {
        return Err(stow_error!(
            "unexpected CMake toolchain contents at {}",
            path.display()
        ));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_implicit_visual_studio_selection_needs_the_host_instance() {
        for (name, value) in [
            ("CMAKE_GENERATOR", "Ninja"),
            ("CMAKE_GENERATOR_INSTANCE", "requested"),
            ("CMAKE_TOOLCHAIN_FILE", "custom.cmake"),
        ] {
            assert!(explicit(|k| (name == k).then(|| value.into())));
        }
        assert!(!explicit(|_| None));
        assert!(!explicit(
            |k| (k == "CMAKE_GENERATOR").then(|| "Visual Studio 18 2026".into())
        ));
    }

    #[test]
    fn selects_only_the_matching_instance_and_keeps_toolchain_files_immutable() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("Visual Studio");
        std::fs::create_dir(&root).unwrap();
        let query = |version: &str| {
            serde_json::to_vec(&serde_json::json!([
                {"installationPath":dir.path(),"installationVersion":"17.1.2.3"},
                {"installationPath":root,"installationVersion":version},
            ]))
            .unwrap()
        };
        let build = |v: &str| select(root.as_os_str(), &query(v)).unwrap();
        let content = build("18.1.2.3");
        assert!(content.contains("Visual Studio,version=18.1.2.3"));
        assert!(!content.contains("17.1.2.3"));
        let output = dir.path().join("tools");
        let path = install(&output, &content).unwrap();
        assert_eq!(path, install(&output, &content).unwrap());
        assert_ne!(path, install(&output, &build("18.2.3.4")).unwrap());
        assert!(select(output.as_os_str(), &query("18.1.2.3")).is_err());
        assert!(select(root.as_os_str(), &query("18.1.2.3;bad")).is_err());
        std::fs::write(&path, b"changed").unwrap();
        assert!(install(&output, &content).is_err());
    }
}
