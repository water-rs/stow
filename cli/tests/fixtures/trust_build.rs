fn main() {
    let path = std::env::var_os("SSL_CERT_FILE").expect("exported macOS TLS trust bundle");
    let pem = std::fs::read_to_string(&path).expect("read trust bundle");
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(pem.trim_end().ends_with("-----END CERTIFICATE-----"));
    let error = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect_err("build scripts must not be able to write the exported trust bundle");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}
