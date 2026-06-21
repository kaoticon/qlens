// Breadcrumb: crates/qlens-cli/src/main.rs
//! QLens Community command line.

mod commands;
mod render;

fn main() -> std::process::ExitCode {
    commands::execute()
}
