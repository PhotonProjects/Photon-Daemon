//! Execution environment of servers (Docker).
//!
//! `docker` wraps the Docker API calls shared by the daemon, `container` builds the container
//! definitions of servers and `stats` collects their resource usage.

pub mod container;
pub mod docker;
pub mod stats;

use serde::{Deserialize, Serialize};

/// Power state of a server process.
///
/// The lowercase names are part of the Wings protocol (API responses, websocket `status`
/// events) and are also stored in `states.json`, so they must not change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum ProcessState {
    /// No process is running.
    #[default]
    Offline,
    /// A start is in progress: the image is being pulled, the container created and started,
    /// and the process has not printed one of the egg's `done` lines yet.
    Starting,
    /// The process printed a `done` line, or the daemon re-attached to a container that was
    /// already running.
    Running,
    /// A stop was requested and the process has not exited yet.
    Stopping,
}

impl ProcessState {
    /// Name used on the wire, identical to the serde representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            ProcessState::Offline => "offline",
            ProcessState::Starting => "starting",
            ProcessState::Running => "running",
            ProcessState::Stopping => "stopping",
        }
    }

    /// Returns true while the process is starting or running. `Stopping` is not active: such
    /// a server is not started again on boot and its limits are not updated live.
    pub fn is_active(&self) -> bool {
        matches!(self, ProcessState::Starting | ProcessState::Running)
    }
}

impl std::fmt::Display for ProcessState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
