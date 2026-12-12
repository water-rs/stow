#[cfg_attr(
    verbatim,
    link(name = "Catalog", kind = "static", modifiers = "+verbatim")
)]
unsafe extern "C" {
    fn stow_native_num() -> i32;
}

pub fn value() -> i32 {
    unsafe { stow_native_num() }
}
