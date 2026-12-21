//! Photon Daemon
//!
//! The game server control plane of Photon Panel. It manages game server
//! containers, exposes an HTTP/WebSocket API consumed by the Panel and the
//! browser, and runs an embedded SFTP server.
//!
//! Command line handling and the boot sequence live in `cli`.

/// Opt-in allocator (`--features mimalloc`). The tuned glibc allocator is the
/// default because mimalloc costs about 10 MiB more RSS at idle.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod acme;
mod activity;
mod banner;
mod cli;
mod config;
mod environment;
mod events;
mod filesystem;
mod jwt;
mod logging;
mod parser;
mod remote;
mod router;
mod server;
mod sftp;
mod streams;
mod system;
mod utils;

/// Daemon version from `Cargo.toml`, shown in the banner and sent in the user
/// agent of outgoing requests.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_NAME: &str = "Photon Daemon";

fn main() -> std::process::ExitCode {
    // Must run before any other thread exists (see its safety note).
    utils::tune_allocator();
    cli::main()
}
