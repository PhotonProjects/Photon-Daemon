//! Registry of the servers present on this node.
//!
//! The manager also restores the servers after a daemon restart, persists their states to
//! `states.json` for the next boot, and deletes servers.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;

use super::Server;
use super::download::Downloads;
use super::transfer::Transfers;
use crate::config;
use crate::environment::ProcessState;
use crate::events::{self, Event};
use crate::remote::{self, RawServerData};

/// Servers of the node, keyed by UUID.
pub struct Manager {
    /// A std lock: never held across an await.
    servers: RwLock<HashMap<String, Arc<Server>>>,
    /// `None` only for the default instance used by tests.
    client: Option<remote::Client>,
    /// Shared with every server; wakes the task persisting `states.json`.
    states_notify: Arc<Notify>,
    /// Remote downloads in progress, for every server.
    pub downloads: Arc<Downloads>,
    /// Transfers in progress, for every server.
    pub transfers: Transfers,
}

impl Default for Manager {
    fn default() -> Self {
        Self {
            servers: RwLock::new(HashMap::new()),
            client: None,
            states_notify: Arc::new(Notify::new()),
            downloads: Arc::new(Downloads::default()),
            transfers: Transfers::default(),
        }
    }
}

impl Manager {
    pub fn new(client: remote::Client) -> Arc<Self> {
        Arc::new(Self { client: Some(client), ..Default::default() })
    }

    /// Panel client. Panics on the default (test) instance.
    pub fn client(&self) -> &remote::Client {
        self.client.as_ref().expect("manager created without panel client")
    }

    pub fn get(&self, uuid: &str) -> Option<Arc<Server>> {
        self.servers.read().expect("servers lock poisoned").get(uuid).cloned()
    }

    /// Every server, sorted by UUID.
    pub fn all(&self) -> Vec<Arc<Server>> {
        let mut v: Vec<_> = self.servers.read().expect("servers lock poisoned").values().cloned().collect();
        v.sort_by(|a, b| a.uuid().cmp(b.uuid()));
        v
    }

    pub fn len(&self) -> usize {
        self.servers.read().expect("servers lock poisoned").len()
    }

    /// Registers a server instance (used by tests of other modules).
    #[allow(dead_code)]
    pub fn test_insert(&self, s: Arc<Server>) {
        self.servers.write().expect("servers lock poisoned").insert(s.uuid().to_string(), s);
    }

    fn insert(&self, s: Arc<Server>) {
        self.servers.write().expect("servers lock poisoned").insert(s.uuid().to_string(), s);
        self.states_notify.notify_one();
    }

    /// Builds a server instance from Panel data and registers it.
    ///
    /// A server that is already registered keeps its instance (and so its process, tasks
    /// and state); only its configuration is replaced.
    pub fn add(&self, raw: RawServerData) -> Result<Arc<Server>> {
        if let Some(existing) = self.get(&raw.uuid) {
            existing.update_configuration(&raw)?;
            return Ok(existing);
        }
        let s = Server::new(raw, self.client().clone(), self.states_notify.clone())?;
        self.insert(s.clone());
        Ok(s)
    }

    /// Fetches the configuration of a server from the Panel and registers it.
    pub async fn add_from_panel(&self, uuid: &str) -> Result<Arc<Server>> {
        let raw = self.client().get_server_configuration(uuid).await?;
        self.add(raw)
    }

    /// Unregisters a server.
    pub fn remove(&self, uuid: &str) -> Option<Arc<Server>> {
        let s = self.servers.write().expect("servers lock poisoned").remove(uuid);
        self.states_notify.notify_one();
        s
    }

    /// Loads every server assigned to this node from the Panel. A server whose definition is
    /// invalid is logged and skipped; only a failure to fetch the list is an error.
    pub async fn load_from_panel(&self) -> Result<()> {
        let per_page = config::get().remote_query.boot_servers_per_page;
        let started = std::time::Instant::now();
        let servers =
            self.client().get_servers(per_page).await.context("unable to fetch the server list from the panel")?;
        let total = servers.len();
        for raw in servers {
            let uuid = raw.uuid.clone();
            if let Err(e) = self.add(raw) {
                tracing::error!(server = %uuid, error = format!("{e:#}"), "unable to load server configuration");
            }
        }
        tracing::info!(
            count = self.len(),
            total,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "loaded servers from the panel"
        );
        Ok(())
    }

    /// Restores the state of every server after a daemon (re)start: running
    /// containers are re-attached, servers that were running are started.
    ///
    /// Returns once every server was handled; at most 8 are handled at once so that Docker
    /// and the Panel are not flooded on large nodes.
    pub async fn boot(self: &Arc<Self>) {
        // States saved by the previous run of the daemon.
        let previous = read_states();
        let sem = Arc::new(Semaphore::new(8));
        let mut set = tokio::task::JoinSet::new();
        for s in self.all() {
            let prev = previous.get(s.uuid()).copied().unwrap_or_default();
            let sem = sem.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                if let Err(e) = s.fs.ensure_root().await {
                    tracing::warn!(server = %s.uuid(), error = %e, "unable to create server data directory");
                }
                // Serialised with power actions requested meanwhile, which
                // may already have taken care of the server.
                let guard = s.power_lock.lock().await;
                if s.state() != ProcessState::Offline || s.busy_reason().is_some() {
                    return;
                }
                let running = s.container_running().await;
                if running {
                    let attached = s.reattach().await;
                    // Released before acting further: power actions take `power_lock`
                    // themselves.
                    drop(guard);
                    if s.is_suspended() {
                        tracing::info!(server = %s.uuid(), "server is suspended but running, stopping it");
                        let _ = s.handle_power_action(super::PowerAction::Stop, Some(Duration::from_secs(10))).await;
                        return;
                    }
                    match attached {
                        Ok(()) => tracing::info!(server = %s.uuid(), "re-attached to the running server container"),
                        Err(e) => {
                            tracing::error!(server = %s.uuid(), error = format!("{e:#}"), "unable to re-attach to server container")
                        }
                    }
                } else if prev.is_active() && !s.is_suspended() {
                    // Only servers that were starting or running are started again; a server
                    // that was stopping counts as stopped.
                    drop(guard);
                    tracing::info!(server = %s.uuid(), state = %prev, "server was running before the daemon stopped, starting it");
                    if let Err(e) = s.handle_power_action(super::PowerAction::Start, Some(Duration::from_secs(30))).await {
                        tracing::error!(server = %s.uuid(), error = %e, "unable to start server");
                    }
                }
            });
        }
        while set.join_next().await.is_some() {}

        // Fix permissions and compute disk usage in the background, with a
        // low concurrency so that a node with many servers stays responsive.
        let me = self.clone();
        tokio::spawn(async move {
            let check = config::get().system.check_permissions_on_boot;
            let sem = Arc::new(Semaphore::new(2));
            let mut set = tokio::task::JoinSet::new();
            for s in me.all() {
                let sem = sem.clone();
                set.spawn(async move {
                    let _permit = sem.acquire_owned().await;
                    if check && let Err(e) = s.fs.chown_recursive("/").await {
                        tracing::debug!(server = %s.uuid(), error = %e, "unable to fix file ownership");
                    }
                    let _ = s.fs.disk_usage(false).await;
                });
            }
            while set.join_next().await.is_some() {}
            tracing::debug!("finished boot time filesystem checks");
        });
    }

    /// Persists server states whenever they change (debounced).
    ///
    /// `notify_one` stores at most one permit, so the changes made during the 500 ms delay
    /// and the write are coalesced into the next write. A last write happens on shutdown.
    pub fn spawn_state_persistence(self: &Arc<Self>, shutdown: CancellationToken) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = me.states_notify.notified() => {}
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
                me.persist_states();
            }
            me.persist_states();
        });
    }

    /// Writes `states.json` through a temporary file and a rename, so that a crash never
    /// leaves a truncated file behind.
    pub fn persist_states(&self) {
        // The periodic task and the shutdown path may persist concurrently;
        // they share the temporary file, so serialize them.
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let states: HashMap<String, ProcessState> =
            self.all().into_iter().map(|s| (s.uuid().to_string(), s.state())).collect();
        let path = config::get().states_file();
        let tmp = path.with_extension("json.tmp");
        let res = serde_json::to_vec(&states)
            .map_err(std::io::Error::other)
            .and_then(|data| std::fs::write(&tmp, data))
            .and_then(|_| std::fs::rename(&tmp, &path));
        if let Err(e) = res {
            tracing::warn!(error = %e, path = %path.display(), "unable to persist server states");
        }
    }

    /// Deletes a server: kills its processes, removes its containers and data.
    ///
    /// The data directory is removed in the background; the call does not wait for it. Local
    /// backups are left to the caller.
    pub async fn delete(&self, uuid: &str) -> Result<()> {
        let Some(s) = self.get(uuid) else { return Ok(()) };
        // First, so that the exit of the killed process is neither handled as a crash nor
        // re-attached, and so that the websockets of the server close.
        s.ctx.cancel();
        s.events().publish(Event::Deleted);
        events::revoke(events::Revocation { user: None, servers: vec![uuid.to_string()], jtis: vec![] });
        self.downloads.cancel_server(uuid);
        if let Some(t) = self.transfers.get(uuid) {
            t.cancel();
        }
        if let Err(e) = s.kill().await {
            tracing::debug!(server = %uuid, error = %e, "unable to kill server process");
        }
        s.remove_container().await?;
        let installer = s.installer_container_name();
        let _ = crate::environment::docker::client()
            .remove_container(
                &installer,
                Some(bollard::query_parameters::RemoveContainerOptions { force: true, v: true, link: false }),
            )
            .await;
        {
            let mut tasks = s.tasks.lock().expect("tasks lock poisoned");
            tasks.abort_stats();
            if let Some(h) = tasks.attach.take() {
                h.abort();
            }
        }
        self.remove(uuid);

        let root = s.fs.root().to_path_buf();
        let c = config::get();
        let extra = [std::path::Path::new(&c.system.machine_id.directory).join(uuid), s.install_log_path()];
        tokio::task::spawn_blocking(move || {
            if let Err(e) = std::fs::remove_dir_all(&root)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(path = %root.display(), error = %e, "unable to remove server data directory");
            }
            for p in extra {
                let _ = std::fs::remove_file(p);
            }
        });
        tracing::info!(server = %uuid, "server deleted");
        Ok(())
    }
}

/// Reads the states saved by the previous run. A missing or corrupted file yields an empty
/// map, so every server is then treated as previously offline.
fn read_states() -> HashMap<String, ProcessState> {
    let path = config::get().states_file();
    match std::fs::read(&path) {
        Ok(data) => serde_json::from_slice(&data).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "ignoring corrupted states file");
            HashMap::new()
        }),
        Err(_) => HashMap::new(),
    }
}
