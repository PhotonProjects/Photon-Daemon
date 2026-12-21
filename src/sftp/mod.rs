//! Embedded SFTP server.
//!
//! Users authenticate with `<username>.<server short id>` and either their
//! Panel password or an SSH key registered on the Panel. Credentials are
//! validated by the Panel (`POST /api/remote/sftp/auth`) which returns the
//! server UUID and the permissions of the user on that server.
//!
//! Layout:
//! - [`server`]: TCP listener, per connection lifecycle (login grace period,
//!   revocations, graceful shutdown) and connection limits.
//! - [`ssh`]: the SSH connection handler (authentication against the Panel,
//!   channel policy: only the `sftp` subsystem is allowed).
//! - [`handler`]: the SFTP protocol handler, every filesystem access goes
//!   through the sandboxed [`crate::filesystem::Filesystem`] of the server.
//! - [`auth`]: permissions and per session context.
//! - [`limits`]: concurrent connection counters (per IP while authenticating,
//!   per user once logged in).
//! - [`hostkey`]: persistent Ed25519 host key.
//!
//! Permissions are a snapshot taken at login. Sessions are closed when they
//! are revoked (user deauthorized through `/api/deauthorize-user`, server
//! suspended or deleted), when the daemon shuts down, or after the inactivity
//! timeout of [`server`].

mod auth;
mod handler;
mod hostkey;
mod limits;
mod server;
mod ssh;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use tokio_util::sync::CancellationToken;

use crate::remote;
use crate::server::Manager;

pub use server::SftpServer;

/// Runs the SFTP server until `shutdown` is cancelled.
#[allow(dead_code)] // the daemon binds first (fail-fast) then serves; kept for tests
pub async fn run(manager: Arc<Manager>, client: remote::Client, shutdown: CancellationToken) -> anyhow::Result<()> {
    SftpServer::bind(manager, client).await?.serve(shutdown).await
}
