extern crate proc_macro;

#[proc_macro]
pub fn observed(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let value: u32 = generate::process_id!();
    value.to_string().parse().unwrap()
}
