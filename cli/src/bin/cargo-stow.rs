//! stow exposed as a `cargo` subcommand: `cargo stow <args>` invokes this
//! binary as `cargo-stow stow <args>`, and `stow_cli::run()` strips the
//! repeated subcommand word so both forms parse identically.

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> std::process::ExitCode {
    stow_cli::run()
}
