#[unsafe(no_mangle)]
pub extern "C" fn stow_native_num() -> i32 {
    env!("STOW_TEST_NATIVE_VALUE").parse().unwrap()
}
