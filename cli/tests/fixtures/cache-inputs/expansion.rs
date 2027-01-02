extern crate proc_macro;

use proc_macro::TokenStream;

#[proc_macro]
pub fn record(_: TokenStream) -> TokenStream {
    // Every build in the test has a clean --out-dir. A second invocation
    // of the macro on a miss would observe different external state.
    let args = std::env::args_os().collect::<Vec<_>>();
    let out_dir = args.windows(2).find(|pair| pair[0] == "--out-dir").unwrap();
    let out_dir = std::path::Path::new(&out_dir[1]);
    std::fs::File::create_new(out_dir.join("one-expansion")).unwrap();
    let packed = match std::env::var("EXPANSION_LAYOUT").unwrap().as_str() {
        "natural" => false,
        "packed" => true,
        // The old private discovery command produced different tokens.
        "changing" => args.iter().any(|arg| arg.as_encoded_bytes().starts_with(b"--emit=dep-info="))
            || out_dir.file_name().unwrap().as_encoded_bytes().starts_with(b".stow-expansion-"),
        "invalid" => return r#"compile_error!("invalid layout");"#.parse().unwrap(),
        _ => panic!("unknown record layout"),
    };
    if packed {
        "#[repr(C, packed)] struct Record(u8, u32);"
    } else {
        "#[repr(C)] struct Record(u8, u32);"
    }
    .parse()
    .unwrap()
}
