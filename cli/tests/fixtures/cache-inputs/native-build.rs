fn main() {
    println!(
        "cargo:rustc-link-search=native={}",
        std::env::var("NATIVE_PATH").unwrap()
    );
    println!("cargo::rustc-check-cfg=cfg(verbatim)");
    if std::env::var("VERBATIM").unwrap() == "0" {
        println!("cargo:rustc-link-lib=static:+bundle=stow_native");
    } else {
        println!("cargo::rustc-cfg=verbatim");
    }
}
