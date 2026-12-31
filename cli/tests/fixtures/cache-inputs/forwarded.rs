unsafe extern "C" {
    fn stow_native_num() -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn forwarded_num() -> i32 {
    unsafe { stow_native_num() }
}
