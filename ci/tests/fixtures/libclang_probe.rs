use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(path: *const u16) -> *mut std::ffi::c_void;
}

fn main() {
    let bin = PathBuf::from(std::env::var_os("LIBCLANG_PATH").unwrap());
    let dll = bin.join("libclang.dll");
    let path: Vec<_> = dll.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the DLL path is NUL-terminated and lives through the call.
    let handle = unsafe { LoadLibraryW(path.as_ptr()) };
    assert!(!handle.is_null(), "{}", std::io::Error::last_os_error());
    assert!(
        std::fs::read_dir(bin.parent().unwrap().join("lib/clang"))
            .unwrap()
            .any(|version| version.unwrap().path().join("include/stddef.h").is_file())
    );
}
