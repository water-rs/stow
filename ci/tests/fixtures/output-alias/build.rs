fn main() {
    let out = std::env::var("OUT_DIR").unwrap();
    println!("cargo:rustc-env=DEBUG_OUTPUT_DIR={out}");
}
