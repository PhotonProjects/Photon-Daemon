//! Game servers managed by the daemon.
//!
//! A [`Server`] holds the configuration received from the Panel, its sandboxed filesystem,
//! its event bus (consumed by websockets) and its process state. Its behaviour is split
//! across submodules: `power` (start, stop, crash detection), `console` (output processing),
//! `install`, `backup`, `transfer`, `download` (remote pulls) and `configfiles` (egg
//! configuration files). [`Manager`] is the registry of every server on the node.

pub mod backup;
pub mod config;
mod configfiles;
mod console;
pub mod download;
pub mod install;
pub mod manager;
pub mod power;
pub mod transfer;

pub use manager::Manager;
pub use power::{PowerAction, PowerError};

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use anyhow::{Context, Result};
use serde::Serialize;
use tokio::io::AsyncWrite;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::environment::ProcessState;
use crate::environment::stats::ResourceUsage;
use crate::events::{Bus, Event};
use crate::filesystem::Filesystem;
use crate::remote::{self, RawServerData};
use crate::{config as daemon_config, events};

use self::config::{ProcessConfiguration, ServerConfiguration};
use self::console::ConsoleState;

/// Write half of the container attach stream.
type Stdin = Pin<Box<dyn AsyncWrite + Send>>;

/// Background tasks bound to the current container.
#[derive(Default)]
struct Tasks {
    /// Reads the console output and handles the process exit (see `Server::attach`).
    attach: Option<JoinHandle<()>>,
    /// Collects resource usage while the process runs.
    stats: Option<JoinHandle<()>>,
}

impl Tasks {
    fn abort_stats(&mut self) {
        if let Some(h) = self.stats.take() {
            h.abort();
        }
    }
}

/// A game server of this node.
pub struct Server {
    uuid: String,
    /// Replaced as a whole when the Panel sends a new configuration. Readers clone the `Arc`
    /// (see [`Server::config`]) so the lock is never held across an await.
    cfg: RwLock<Arc<ServerConfiguration>>,
    process: RwLock<Arc<ProcessConfiguration>>,
    fs: Filesystem,
    events: Bus,
    /// Process state. A `watch` channel so that callers can wait for a transition (see
    /// `wait_for_stop`); only changed through [`Server::set_state`].
    state: watch::Sender<ProcessState>,
    /// Last usage sample. `state`, `disk_bytes` and `uptime` are filled in when read (see
    /// [`Server::resources`]).
    resources: Mutex<ResourceUsage>,
    /// Serialises start/stop/restart actions. Exclusive operations (install, restore,
    /// transfer) and the boot sequence take it too. Kill does not, so that it can interrupt
    /// an action that holds it.
    power_lock: tokio::sync::Mutex<()>,
    /// Cancelled to abort the start in progress (kill, install, restore,
    /// transfer). Replaced by every start/restart.
    start_cancel: Mutex<CancellationToken>,
    /// `None` while no container is attached. A tokio mutex because writes are awaited.
    stdin: tokio::sync::Mutex<Option<Stdin>>,
    /// Busy flags of the exclusive operations. Each is set before its operation waits for
    /// `power_lock`, which is why power actions check them again once they hold the lock.
    installing: AtomicBool,
    transferring: AtomicBool,
    restoring: AtomicBool,
    /// Set when the daemon asked the process to stop, so that its exit is not
    /// treated as a crash.
    stop_requested: AtomicBool,
    /// Time of the last automatic restart after a crash, used to stop restart loops.
    last_crash: Mutex<Option<Instant>>,
    /// Start time of the container as reported by Docker, for the uptime. `None` while no
    /// process runs.
    started_at: Mutex<Option<chrono::DateTime<chrono::Utc>>>,
    console: ConsoleState,
    tasks: Mutex<Tasks>,
    /// Websocket token identifiers revoked by the Panel, mapped to the time of the denial
    /// (Unix seconds).
    denied_jtis: Mutex<HashMap<String, i64>>,
    /// `None` only for test instances.
    client: Option<remote::Client>,
    /// Shared with the [`Manager`]: wakes the task that persists `states.json`.
    states_notify: Arc<Notify>,
    /// Cancelled when the server is deleted from the node.
    ctx: CancellationToken,
}

/// Server representation returned by the API.
#[derive(Serialize)]
pub struct ApiView {
    pub state: ProcessState,
    pub is_suspended: bool,
    pub utilization: ResourceUsage,
    pub configuration: Arc<ServerConfiguration>,
}

impl Server {
    /// Builds a server from the data returned by the Panel.
    pub fn new(raw: RawServerData, client: remote::Client, states_notify: Arc<Notify>) -> Result<Arc<Server>> {
        let (cfg, process) = decode(&raw)?;
        let root = Path::new(&daemon_config::get().system.data).join(&cfg.uuid);
        let fs = Filesystem::new(root, cfg.build.disk_bytes(), &cfg.egg.file_denylist);
        let console = ConsoleState::new(&process);
        Ok(Arc::new(Server {
            uuid: cfg.uuid.clone(),
            cfg: RwLock::new(Arc::new(cfg)),
            process: RwLock::new(Arc::new(process)),
            fs,
            events: Bus::new(),
            state: watch::channel(ProcessState::Offline).0,
            resources: Mutex::new(ResourceUsage::default()),
            power_lock: tokio::sync::Mutex::new(()),
            start_cancel: Mutex::new(CancellationToken::new()),
            stdin: tokio::sync::Mutex::new(None),
            installing: AtomicBool::new(false),
            transferring: AtomicBool::new(false),
            restoring: AtomicBool::new(false),
            stop_requested: AtomicBool::new(false),
            last_crash: Mutex::new(None),
            started_at: Mutex::new(None),
            console,
            tasks: Mutex::new(Tasks::default()),
            denied_jtis: Mutex::new(HashMap::new()),
            client: Some(client),
            states_notify,
            ctx: CancellationToken::new(),
        }))
    }

    /// Minimal instance used by unit/integration tests of other modules.
    #[allow(dead_code)]
    pub fn test_instance(uuid: &str, root: PathBuf) -> Arc<Server> {
        let cfg = ServerConfiguration { uuid: uuid.to_string(), ..Default::default() };
        let process = ProcessConfiguration::default();
        Arc::new(Server {
            uuid: uuid.to_string(),
            console: ConsoleState::new(&process),
            cfg: RwLock::new(Arc::new(cfg)),
            process: RwLock::new(Arc::new(process)),
            fs: Filesystem::new(root, 0, &[]),
            events: Bus::new(),
            state: watch::channel(ProcessState::Offline).0,
            resources: Mutex::new(ResourceUsage::default()),
            power_lock: tokio::sync::Mutex::new(()),
            start_cancel: Mutex::new(CancellationToken::new()),
            stdin: tokio::sync::Mutex::new(None),
            installing: AtomicBool::new(false),
            transferring: AtomicBool::new(false),
            restoring: AtomicBool::new(false),
            stop_requested: AtomicBool::new(false),
            last_crash: Mutex::new(None),
            started_at: Mutex::new(None),
            tasks: Mutex::new(Tasks::default()),
            denied_jtis: Mutex::new(HashMap::new()),
            client: None,
            states_notify: Arc::new(Notify::new()),
            ctx: CancellationToken::new(),
        })
    }

    pub fn uuid(&self) -> &str {
        &self.uuid
    }

    /// First segment of the UUID, used in logs and SFTP usernames.
    pub fn short_id(&self) -> &str {
        self.uuid.split('-').next().unwrap_or(&self.uuid)
    }

    /// Snapshot of the server configuration; it does not change if the Panel sends a new one.
    pub fn config(&self) -> Arc<ServerConfiguration> {
        self.cfg.read().expect("server config lock poisoned").clone()
    }

    pub fn process_config(&self) -> Arc<ProcessConfiguration> {
        self.process.read().expect("process config lock poisoned").clone()
    }

    pub fn filesystem(&self) -> &Filesystem {
        &self.fs
    }

    pub fn events(&self) -> &Bus {
        &self.events
    }

    pub fn context(&self) -> &CancellationToken {
        &self.ctx
    }

    pub(crate) fn client(&self) -> Result<&remote::Client> {
        self.client.as_ref().context("server has no panel client")
    }

    pub fn state(&self) -> ProcessState {
        *self.state.borrow()
    }

    pub fn subscribe_state(&self) -> watch::Receiver<ProcessState> {
        self.state.subscribe()
    }

    pub fn is_suspended(&self) -> bool {
        self.config().suspended
    }

    pub fn is_installing(&self) -> bool {
        self.installing.load(Ordering::Acquire)
    }

    pub fn is_transferring(&self) -> bool {
        self.transferring.load(Ordering::Acquire)
    }

    pub fn set_transferring(&self, v: bool) {
        self.transferring.store(v, Ordering::Release);
    }

    pub fn is_restoring(&self) -> bool {
        self.restoring.load(Ordering::Acquire)
    }

    pub fn set_restoring(&self, v: bool) {
        self.restoring.store(v, Ordering::Release);
    }

    /// Marks the server as restoring. Returns false if it already was.
    pub fn begin_restoring(&self) -> bool {
        !self.restoring.swap(true, Ordering::AcqRel)
    }

    /// Describes why the server cannot be manipulated right now, if any.
    pub fn busy_reason(&self) -> Option<&'static str> {
        if self.is_installing() {
            Some("the server is currently being installed")
        } else if self.is_transferring() {
            Some("the server is currently being transferred")
        } else if self.is_restoring() {
            Some("a backup is currently being restored")
        } else {
            None
        }
    }

    /// Updates the process state, notifying websockets and persisting it.
    ///
    /// Does nothing when the state is unchanged. Going offline also clears the live usage
    /// figures so that a stopped server does not keep reporting its last sample.
    pub fn set_state(&self, next: ProcessState) {
        let mut previous = next;
        let changed = self.state.send_if_modified(|cur| {
            if *cur == next {
                return false;
            }
            previous = *cur;
            *cur = next;
            true
        });
        if !changed {
            return;
        }
        tracing::debug!(server = %self.uuid, state = %next, "server state changed");
        if let Some(client) = &self.client {
            push_state_change(client.clone(), self.uuid.clone(), previous, next);
        }
        {
            let mut r = self.resources.lock().expect("resources lock poisoned");
            r.state = next;
            if next == ProcessState::Offline {
                r.memory_bytes = 0;
                r.cpu_absolute = 0.0;
                r.uptime = 0;
                r.network = Default::default();
            }
        }
        self.events.publish(Event::Status(next));
        self.states_notify.notify_one();
    }

    /// Snapshot of the resource usage.
    ///
    /// The uptime is computed at read time from the container start time while the process
    /// is starting, running or stopping. Without a limit reported by the container, the
    /// configured limit (overhead included) is used.
    pub fn resources(&self) -> ResourceUsage {
        let mut r = self.resources.lock().expect("resources lock poisoned").clone();
        r.state = self.state();
        r.disk_bytes = self.fs.cached_usage();
        if r.memory_limit_bytes == 0 {
            r.memory_limit_bytes = self.config().build.bounded_memory_bytes().max(0) as u64;
        }
        if let Some(started) = *self.started_at.lock().expect("started_at lock poisoned")
            && (r.state.is_active() || r.state == ProcessState::Stopping)
        {
            r.uptime = (chrono::Utc::now() - started).num_milliseconds().max(0);
        }
        r
    }

    pub fn api_view(&self) -> ApiView {
        ApiView {
            state: self.state(),
            is_suspended: self.is_suspended(),
            utilization: self.resources(),
            configuration: self.config(),
        }
    }

    /// Replaces the configuration with data coming from the Panel.
    ///
    /// The running container is not touched: [`Server::sync`] applies the new resource limits
    /// live, everything else takes effect when the container is recreated on the next start.
    pub fn update_configuration(&self, raw: &RawServerData) -> Result<()> {
        let (cfg, process) = decode(raw)?;
        self.fs.set_disk_limit(cfg.build.disk_bytes());
        self.fs.set_denylist(&cfg.egg.file_denylist);
        self.console.update(&process);
        *self.cfg.write().expect("server config lock poisoned") = Arc::new(cfg);
        *self.process.write().expect("process config lock poisoned") = Arc::new(process);
        Ok(())
    }

    /// Fetches the latest configuration from the Panel and applies it,
    /// including live resource limit updates of a running container.
    pub async fn sync(self: &Arc<Self>) -> Result<()> {
        let raw = self
            .client()?
            .get_server_configuration(&self.uuid)
            .await
            .context("unable to sync server configuration with the panel")?;
        let was_suspended = self.is_suspended();
        self.update_configuration(&raw)?;
        if self.is_suspended() && !was_suspended {
            // Closes every websocket and SFTP session of the server.
            events::revoke(events::Revocation { user: None, servers: vec![self.uuid.clone()], jtis: vec![] });
            if self.state() != ProcessState::Offline {
                tracing::info!(server = %self.uuid, "server has been suspended, stopping it");
                self.cancel_start();
                // Spawned because this may run inside a power action that holds `power_lock`.
                // The egg's graceful stop is tried first; a process still running after a
                // minute is killed, a suspended server must not keep running.
                let me = self.clone();
                tokio::spawn(async move {
                    let wait = Some(std::time::Duration::from_secs(120));
                    if let Err(e) = me.clone().power_action_boxed(PowerAction::Stop, wait).await {
                        tracing::warn!(server = %me.uuid, error = %e, "unable to stop suspended server");
                    }
                    if let Err(e) = me.wait_for_stop(std::time::Duration::from_secs(60), true).await {
                        tracing::warn!(server = %me.uuid, error = %e, "unable to kill suspended server");
                    }
                });
            }
        }
        if self.state().is_active()
            && let Err(e) = self.update_container_limits().await
        {
            tracing::warn!(server = %self.uuid, error = %e, "unable to apply new resource limits to the running container");
        }
        Ok(())
    }

    /// Records the identifiers of websocket tokens the Panel revoked and
    /// closes the sessions using them. Panels derive the identifier from the
    /// (user, server) pair, so only tokens issued up to now are denied: the
    /// user can still connect with a token issued afterwards.
    pub fn deny_jtis(&self, jtis: &[String]) {
        let jtis: Vec<String> = jtis.iter().filter(|j| !j.is_empty()).cloned().collect();
        if jtis.is_empty() {
            return;
        }
        let now = chrono::Utc::now().timestamp();
        {
            let mut d = self.denied_jtis.lock().expect("jti lock poisoned");
            // Websocket tokens live for minutes, so denials older than an hour can no longer
            // match a valid token and are dropped.
            d.retain(|_, at| now - *at < 3600);
            for j in &jtis {
                d.insert(j.clone(), now);
            }
        }
        events::revoke(events::Revocation { user: None, servers: vec![self.uuid.clone()], jtis });
    }

    /// Returns true when a token with identifier `jti`, issued at `iat`
    /// (seconds), was revoked.
    pub fn is_jti_denied(&self, jti: &str, iat: Option<i64>) -> bool {
        match self.denied_jtis.lock().expect("jti lock poisoned").get(jti) {
            None => false,
            // Without `iat` the token cannot be proven newer than the denial.
            Some(at) => iat.is_none_or(|iat| iat <= *at),
        }
    }

    /// Path of the installation log of this server.
    pub fn install_log_path(&self) -> PathBuf {
        daemon_config::get().install_log_directory().join(format!("{}.log", self.uuid))
    }

    /// Name of the Docker container of the installer.
    pub fn installer_container_name(&self) -> String {
        format!("{}_installer", self.uuid)
    }
}

/// Decodes the settings and process configuration sent by the Panel.
///
/// The UUID inside the settings wins over the one of the envelope. It must be a valid UUID
/// because it is used as a path component and as the container name.
fn decode(raw: &RawServerData) -> Result<(ServerConfiguration, ProcessConfiguration)> {
    let mut cfg: ServerConfiguration =
        serde_json::from_value(raw.settings.clone()).context("invalid server settings received from the panel")?;
    if cfg.uuid.is_empty() {
        cfg.uuid = raw.uuid.clone();
    }
    if cfg.uuid.is_empty() || uuid::Uuid::parse_str(&cfg.uuid).is_err() {
        anyhow::bail!("server definition has an invalid uuid {:?}", cfg.uuid);
    }
    let process: ProcessConfiguration = if raw.process_configuration.is_null() {
        ProcessConfiguration::default()
    } else {
        serde_json::from_value(raw.process_configuration.clone())
            .context("invalid process configuration received from the panel")?
    };
    Ok((cfg, process))
}

/// Queues a state change notification for the Panel. Pushes go through one
/// background task in order, so the Panel sees the changes of a server in the
/// order they happened; the caller (often the console reader) never waits for
/// the Panel. When the Panel is slow or unreachable and the queue is full,
/// notifications are dropped: the Panel also learns the state from the
/// websocket and the next changes.
fn push_state_change(client: remote::Client, uuid: String, previous: ProcessState, new: ProcessState) {
    type Push = (remote::Client, String, ProcessState, ProcessState);
    static QUEUE: std::sync::OnceLock<tokio::sync::mpsc::Sender<Push>> = std::sync::OnceLock::new();
    // The first push spawns the task, which needs a runtime.
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let tx = QUEUE.get_or_init(|| {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Push>(1024);
        tokio::spawn(async move {
            while let Some((client, uuid, previous, new)) = rx.recv().await {
                match client.push_state_change(&uuid, previous, new).await {
                    Ok(()) => {}
                    // Pterodactyl panels have no such route.
                    Err(remote::RemoteError::Http { status, .. }) if status == reqwest::StatusCode::NOT_FOUND => {
                        tracing::debug!(server = %uuid, "the panel does not track container status changes")
                    }
                    Err(e) => {
                        tracing::warn!(server = %uuid, error = %e, "unable to push the server state to the panel")
                    }
                }
            }
        });
        tx
    });
    if tx.try_send((client, uuid, previous, new)).is_err() {
        tracing::debug!("state change notification queue full, dropping one");
    }
}
