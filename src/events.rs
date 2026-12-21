//! Server events (consumed by websockets) and global session revocations.
//!
//! Each server has a broadcast `Bus` carrying console output, state changes,
//! stats and operation progress to its websocket sessions. Revocations go
//! through a single process wide channel watched by every websocket and SFTP
//! session; the denylist also keeps revoked users from reconnecting with
//! tokens issued before the revocation.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::broadcast;

use crate::environment::ProcessState;

/// Capacity of the per-server event bus. Slow websocket consumers that fall
/// behind simply skip messages instead of applying back pressure on the
/// server process.
pub const BUS_CAPACITY: usize = 256;

/// Event published on a server bus. Payloads are `Arc<str>` so broadcasting to
/// many subscribers does not copy them.
#[derive(Debug, Clone)]
pub enum Event {
    /// One console line of the game server.
    ConsoleOutput(Arc<str>),
    /// One line of installer output.
    InstallOutput(Arc<str>),
    InstallStarted,
    InstallCompleted,
    /// New process state.
    Status(ProcessState),
    /// Pre-serialized resource usage JSON.
    Stats(Arc<str>),
    /// Message from the daemon itself, shown in the console (e.g. the failure
    /// of a background power action).
    DaemonMessage(Arc<str>),
    /// Backup completion; `data` is a pre-serialized JSON object.
    BackupCompleted {
        uuid: Arc<str>,
        data: Arc<str>,
    },
    BackupRestoreCompleted,
    /// One progress line of a transfer.
    TransferLogs(Arc<str>),
    /// Transfer state (`pending`, `processing`, `completed`, `failed`,
    /// `cancelled`...).
    TransferStatus(Arc<str>),
    /// The server was deleted from the node; websocket sessions forward it
    /// and close.
    Deleted,
}

/// Permission a websocket client needs to receive an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventScope {
    Everyone,
    Install,
    Transfer,
    Backups,
}

impl Event {
    /// Wire name (`event` field) expected by the Panel's console. Backup
    /// completion carries the backup UUID in the name itself.
    pub fn name(&self) -> std::borrow::Cow<'static, str> {
        use std::borrow::Cow::*;
        match self {
            Event::ConsoleOutput(_) => Borrowed("console output"),
            Event::InstallOutput(_) => Borrowed("install output"),
            Event::InstallStarted => Borrowed("install started"),
            Event::InstallCompleted => Borrowed("install completed"),
            Event::Status(_) => Borrowed("status"),
            Event::Stats(_) => Borrowed("stats"),
            Event::DaemonMessage(_) => Borrowed("daemon message"),
            Event::BackupCompleted { uuid, .. } => Owned(format!("backup completed:{uuid}")),
            Event::BackupRestoreCompleted => Borrowed("backup restore completed"),
            Event::TransferLogs(_) => Borrowed("transfer logs"),
            Event::TransferStatus(_) => Borrowed("transfer status"),
            Event::Deleted => Borrowed("deleted"),
        }
    }

    /// Wire arguments (`args` field): zero or one string.
    pub fn args(&self) -> Vec<&str> {
        match self {
            Event::ConsoleOutput(s)
            | Event::InstallOutput(s)
            | Event::Stats(s)
            | Event::DaemonMessage(s)
            | Event::TransferLogs(s)
            | Event::TransferStatus(s) => vec![s],
            Event::Status(s) => vec![s.as_str()],
            Event::BackupCompleted { data, .. } => vec![data],
            Event::InstallStarted | Event::InstallCompleted | Event::BackupRestoreCompleted | Event::Deleted => vec![],
        }
    }

    pub fn scope(&self) -> EventScope {
        match self {
            Event::InstallOutput(_) | Event::InstallStarted | Event::InstallCompleted => EventScope::Install,
            Event::TransferLogs(_) | Event::TransferStatus(_) => EventScope::Transfer,
            Event::BackupCompleted { .. } => EventScope::Backups,
            _ => EventScope::Everyone,
        }
    }

    /// Serializes the event into the websocket wire format.
    pub fn to_ws_message(&self) -> String {
        serde_json::json!({ "event": self.name(), "args": self.args() }).to_string()
    }
}

/// Per-server publish/subscribe bus. Clones share the same channel.
#[derive(Debug, Clone)]
pub struct Bus {
    tx: broadcast::Sender<Event>,
}

impl Default for Bus {
    fn default() -> Self {
        Self::new()
    }
}

impl Bus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(BUS_CAPACITY);
        Self { tx }
    }

    pub fn publish(&self, e: Event) {
        // No subscribers is the common case for idle servers; ignore it.
        let _ = self.tx.send(e);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }

    /// Lets producers skip building events (console lines, stats JSON) when
    /// no websocket is listening.
    pub fn has_subscribers(&self) -> bool {
        self.tx.receiver_count() > 0
    }

    pub fn console(&self, line: impl Into<Arc<str>>) {
        self.publish(Event::ConsoleOutput(line.into()));
    }

    pub fn daemon_message(&self, msg: impl Into<Arc<str>>) {
        self.publish(Event::DaemonMessage(msg.into()));
    }
}

/// A request to terminate websocket and SFTP sessions.
#[derive(Debug, Clone, Default)]
pub struct Revocation {
    /// Only sessions of this user are closed. `None` targets every user.
    pub user: Option<String>,
    /// Only sessions attached to these servers are closed. Empty targets
    /// every server.
    pub servers: Vec<String>,
    /// Only websocket sessions authenticated with a token carrying one of
    /// these identifiers are closed. Empty targets every session.
    pub jtis: Vec<String>,
}

impl Revocation {
    /// `jti` is the token identifier of the session, if any (SFTP sessions
    /// have none and never match a revocation targeting identifiers).
    pub fn matches(&self, user: &str, server: &str, jti: Option<&str>) -> bool {
        self.user.as_deref().is_none_or(|u| u == user)
            && (self.servers.is_empty() || self.servers.iter().any(|s| s == server))
            && (self.jtis.is_empty() || jti.is_some_and(|j| self.jtis.iter().any(|x| x == j)))
    }
}

/// Process wide revocation channel. The sender is never dropped. A receiver
/// that falls more than 64 revocations behind misses the oldest ones.
fn revocation_bus() -> &'static broadcast::Sender<Revocation> {
    static BUS: OnceLock<broadcast::Sender<Revocation>> = OnceLock::new();
    BUS.get_or_init(|| broadcast::channel(64).0)
}

/// Closes the matching websocket/SFTP sessions. When a user is given, every
/// token issued to that user (for the given servers) up to now is also denied,
/// so the client cannot simply reconnect with a token it already holds.
pub fn revoke(r: Revocation) {
    // Revocations without a user (server deletion or suspension, `ws/deny`)
    // only close sessions; `ws/deny` keeps its own per-server list.
    if let Some(user) = &r.user {
        let now = now_secs();
        let mut d = denylist().lock().unwrap_or_else(|e| e.into_inner());
        // Expired entries are only pruned here.
        d.retain(|_, t| now - *t < DENYLIST_RETENTION_SECS);
        if r.servers.is_empty() {
            d.insert(("*".to_string(), user.clone()), now);
        }
        for s in &r.servers {
            d.insert((s.clone(), user.clone()), now);
        }
    }
    let _ = revocation_bus().send(r);
}

/// Revocations are kept longer than the lifetime of any Panel token.
const DENYLIST_RETENTION_SECS: f64 = 3600.0;

/// Time of the last revocation (unix seconds, fractional) per (server UUID or
/// `*` for every server, user UUID).
fn denylist() -> &'static Mutex<HashMap<(String, String), f64>> {
    static D: OnceLock<Mutex<HashMap<(String, String), f64>>> = OnceLock::new();
    D.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_secs() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Unix time at which the daemon booted. Revocations only live in memory,
/// so tokens issued before the boot are refused (they could have been
/// revoked before a restart).
fn boot_time() -> f64 {
    static BOOT: OnceLock<f64> = OnceLock::new();
    *BOOT.get_or_init(now_secs)
}

/// Records the boot time. Called once at startup.
pub fn mark_boot() {
    let _ = boot_time();
}

/// Returns true for tokens issued before the daemon booted. Tokens carry
/// whole seconds, so tokens issued during the boot second are accepted.
pub fn issued_before_boot(iat: Option<i64>) -> bool {
    iat.is_some_and(|iat| (iat as f64) < boot_time().floor())
}

/// Returns true when a user token for `server`, issued at `iat` (seconds),
/// must be refused.
///
/// A token issued during the second of the revocation is refused too (`iat`
/// has no fraction); tokens issued from the next second on are accepted.
pub fn token_denied(server: &str, user: &str, iat: Option<i64>) -> bool {
    if issued_before_boot(iat) {
        return true;
    }
    let d = denylist().lock().unwrap_or_else(|e| e.into_inner());
    let revoked = [(server, user), ("*", user)]
        .iter()
        .filter_map(|(s, u)| d.get(&(s.to_string(), u.to_string())).copied())
        .fold(None, |acc: Option<f64>, t| Some(acc.map_or(t, |a| a.max(t))));
    match (revoked, iat) {
        (None, _) => false,
        // Without `iat` the token cannot be proven newer than the revocation.
        (Some(_), None) => true,
        (Some(t), Some(iat)) => (iat as f64) <= t,
    }
}

/// Receives the revocations sent after this call.
pub fn subscribe_revocations() -> broadcast::Receiver<Revocation> {
    revocation_bus().subscribe()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format() {
        let e = Event::ConsoleOutput("hello".into());
        assert_eq!(e.to_ws_message(), r#"{"event":"console output","args":["hello"]}"#);
        let e = Event::BackupCompleted { uuid: "b1".into(), data: "{}".into() };
        assert_eq!(e.name(), "backup completed:b1");
        assert_eq!(e.scope(), EventScope::Backups);
        assert_eq!(Event::Status(ProcessState::Running).to_ws_message(), r#"{"event":"status","args":["running"]}"#);
    }

    #[test]
    fn revocation_matching() {
        let r = Revocation { user: Some("u".into()), servers: vec![], jtis: vec![] };
        assert!(r.matches("u", "any", None));
        assert!(!r.matches("x", "any", None));
        let r = Revocation { user: None, servers: vec!["s".into()], jtis: vec![] };
        assert!(r.matches("anyone", "s", Some("j")));
        assert!(!r.matches("anyone", "t", None));
        let r = Revocation { servers: vec!["s".into()], jtis: vec!["j1".into()], ..Default::default() };
        assert!(r.matches("anyone", "s", Some("j1")));
        assert!(!r.matches("anyone", "s", Some("j2")));
        assert!(!r.matches("anyone", "s", None), "sessions without a token identifier");
        assert!(!r.matches("anyone", "t", Some("j1")));
    }

    #[test]
    fn denylist() {
        mark_boot();
        let now = now_secs() as i64;
        assert!(!token_denied("srv-a", "user-a", Some(now)));
        assert!(token_denied("srv-a", "user-a", Some(now - 3600)), "token issued before boot");
        revoke(Revocation { user: Some("user-a".into()), servers: vec!["srv-a".into()], jtis: vec![] });
        assert!(token_denied("srv-a", "user-a", Some(now)));
        assert!(token_denied("srv-a", "user-a", None));
        assert!(!token_denied("srv-b", "user-a", Some(now)));
        assert!(!token_denied("srv-a", "user-b", Some(now)));
        assert!(!token_denied("srv-a", "user-a", Some(now + 2)), "token issued after the revocation");
        revoke(Revocation { user: Some("user-c".into()), servers: vec![], jtis: vec![] });
        assert!(token_denied("srv-z", "user-c", Some(now)));
    }
}
