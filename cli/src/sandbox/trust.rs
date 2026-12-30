//! Export the public trust anchors before Seatbelt closes `SecurityServer`.
//! trustd can evaluate a chain in the sandbox, but clients that enumerate
//! trust settings to build their own store otherwise see no certificates.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use rustls_pki_types::CertificateDer;
use stow_types::error::Result;

pub(super) fn directory(home: &Path) -> PathBuf {
    home.join("stow").join("trust")
}

fn configured(dir: &Path, args: &[OsString], home: &Path) -> bool {
    let args = args.split(|arg| arg == "--").next().unwrap_or_default();
    crate::mold::cargo_config_documents(dir, args, Some(home))
        .iter()
        .any(|(_, doc)| {
            doc.get("env").is_some_and(|env| {
                env.get("SSL_CERT_FILE").is_some() || env.get("SSL_CERT_DIR").is_some()
            })
        })
}

pub async fn export(request: Option<&super::SandboxRequest<'_>>) -> Result<Option<PathBuf>> {
    if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some() {
        return Ok(None);
    }
    let home = crate::config::require_cargo_home()?;
    // Cargo has already applied its configuration when invoking a test
    // runner. A build launcher still has to check what Cargo will set.
    let cargo = request.map(|r| (r.cargo_dir.to_owned(), r.cargo_args.to_vec()));
    smol::unblock(move || {
        if cargo.is_some_and(|(dir, args)| configured(&dir, &args, &home)) {
            return Ok(None);
        }
        let roots = rustls_native_certs::load_native_certs();
        if !roots.errors.is_empty() {
            return Err(stow_types::stow_error!(
                "read macOS TLS trust settings: {:?}",
                roots.errors
            ));
        }
        publish(&directory(&home.canonicalize()?), roots.certs).map(Some)
    })
    .await
}

type Builder<N> = heel::SandboxConfigBuilder<N, heel::IpcUnconfigured>;

pub fn grant<N: heel::NetworkPolicy>(
    builder: Builder<N>,
    path: Option<PathBuf>,
) -> Result<(Builder<N>, Option<String>)> {
    let Some(path) = path else {
        return Ok((builder, None));
    };
    let resolved = heel::ResolvedPath::new(path)
        .map_err(|error| stow_types::stow_error!("resolve TLS trust bundle: {error}"))?;
    let file = super::utf8(resolved.as_path().as_os_str(), "TLS trust bundle")?;
    Ok((builder.readable(resolved), Some(file)))
}

fn publish(dir: &Path, mut roots: Vec<CertificateDer<'_>>) -> Result<PathBuf> {
    if roots.is_empty() {
        return Err(stow_types::stow_error!(
            "macOS returned no trusted TLS roots"
        ));
    }
    // Native trust settings arrive in hash-map order. Keep the env value
    // stable for Cargo's rerun-if-env-changed until the trust set changes.
    roots.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
    let mut pem = Vec::new();
    for der in roots {
        let block = pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &der)
            .map_err(|err| stow_types::stow_error!("encode macOS TLS trust anchor: {err}"))?;
        pem.extend_from_slice(block.as_bytes());
    }
    std::fs::create_dir_all(dir)?;
    heel::ResolvedPath::new(dir)
        .map_err(|error| stow_types::stow_error!("resolve TLS trust directory: {error}"))?;
    let path = dir.join(format!("{}.pem", blake3::hash(&pem)));
    if path.try_exists()? {
        if !path.symlink_metadata()?.is_file() || std::fs::read(&path)? != pem {
            return Err(stow_types::stow_error!(
                "TLS trust bundle differs from its digest at {}",
                path.display()
            ));
        }
    } else {
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        temp.write_all(&pem)?;
        temp.persist(&path).map_err(|err| err.error)?;
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::pem::PemObject;

    #[test]
    fn bundle_tracks_the_set_of_trusted_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        let mut roots: Vec<_> = ["one.test", "two.test"]
            .map(|name| {
                rcgen::generate_simple_self_signed(vec![name.to_owned()])
                    .unwrap()
                    .cert
                    .der()
                    .clone()
            })
            .into();
        let path = publish(&dir, roots.clone()).unwrap();
        roots.reverse();
        assert_eq!(path, publish(&dir, roots.clone()).unwrap());
        roots.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
        let parsed = CertificateDer::pem_file_iter(&path)
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(parsed, roots);
        std::fs::write(&path, b"changed").unwrap();
        assert!(publish(&dir, roots.clone()).is_err());
        let redirected = tempfile::tempdir().unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(redirected.path(), &link).unwrap();
        assert!(publish(&link, roots.clone()).is_err());
        assert_eq!(redirected.path().read_dir().unwrap().count(), 0);
        roots.pop();
        assert_ne!(path, publish(&dir, roots).unwrap());
        assert!(publish(&dir, Vec::new()).is_err());
    }

    #[test]
    fn respect_cargo_env_and_stop_at_program_arguments() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let key = OsString::from("env.SSL_CERT_FILE='custom.pem'");
        assert!(!configured(
            dir.path(),
            &["--".into(), "--config".into(), key.clone()],
            &home
        ));
        assert!(configured(dir.path(), &["--config".into(), key], &home));
        std::fs::create_dir(&home).unwrap();
        std::fs::write(home.join("config.toml"), "env.SSL_CERT_DIR = 'custom'").unwrap();
        assert!(configured(dir.path(), &[], &home));
    }
}
