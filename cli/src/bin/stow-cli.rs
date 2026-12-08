//! The canonical stow entrypoint installed on user machines; all behavior
//! lives in `stow_cli::run()`.

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> std::process::ExitCode {
    stow_cli::run()
}
