//! Short alias for the stow CLI; resolves to `stow_cli::run()` like the
//! canonical `stow-cli` binary.

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> std::process::ExitCode {
    stow_cli::run()
}
