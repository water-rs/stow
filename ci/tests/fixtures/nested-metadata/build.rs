use std::process::Command;

fn main() {
    let metadata = Command::new(std::env::var_os("CARGO").unwrap())
        .args([
            "metadata",
            "--all-features",
            "--format-version=1",
            "--frozen",
        ])
        .output()
        .unwrap();
    assert!(
        metadata.status.success(),
        "nested metadata: {}",
        String::from_utf8_lossy(&metadata.stderr)
    );
    assert!(String::from_utf8(metadata.stdout)
        .unwrap()
        .contains("dev-input"));
}
