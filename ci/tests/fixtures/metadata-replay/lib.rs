extern crate proc_macro;

#[proc_macro]
pub fn process_id(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
    std::process::id().to_string().parse().unwrap()
}
