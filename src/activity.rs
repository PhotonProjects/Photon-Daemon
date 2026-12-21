//! Activity log: user actions performed directly against the daemon (SFTP,
//! websocket console commands, power actions...) are buffered and periodically
//! delivered to the Panel.
//!
//! Entries are kept in memory and persisted to `<root>/activity.jsonl` so that
//! nothing is lost across restarts. SFTP events are aggregated (one entry per
//! user/server/event with the list of affected files) to avoid flooding the
//! Panel when a client uploads thousands of files.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::config;
use crate::remote;

/// Maximum number of entries kept in memory when the Panel is unreachable.
const MAX_PENDING: usize = 50_000;
/// Maximum number of files listed in a single aggregated SFTP entry.
const MAX_FILES_PER_ENTRY: usize = 500;
/// Window during which identical SFTP events are merged together.
const AGGREGATION_WINDOW_SECS: i64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Activity {
    /// UUID of the user who performed the action (none for system actions).
    pub user: Option<String>,
    pub server: String,
    pub event: String,
    #[serde(default)]
    pub metadata: serde_json::Value,
    #[serde(default)]
    pub ip: String,
    pub timestamp: DateTime<Utc>,
}

impl Activity {
    pub fn new(server: impl Into<String>, event: impl Into<String>) -> Self {
        Self {
            user: None,
            server: server.into(),
            event: event.into(),
            metadata: serde_json::Value::Object(Default::default()),
            ip: String::new(),
            timestamp: Utc::now(),
        }
    }

    pub fn user(mut self, user: Option<impl Into<String>>) -> Self {
        self.user = user.map(Into::into).filter(|u: &String| !u.is_empty());
        self
    }

    pub fn ip(mut self, ip: impl Into<String>) -> Self {
        self.ip = ip.into();
        self
    }

    pub fn metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = metadata;
        self
    }
}

struct Store {
    file: PathBuf,
    pending: Mutex<Vec<Activity>>,
    dirty: AtomicBool,
}

static STORE: OnceLock<Store> = OnceLock::new();

/// Loads persisted entries. Must be called once at boot.
pub fn init(file: &Path) {
    let mut pending = Vec::new();
    if let Ok(raw) = std::fs::read_to_string(file) {
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            match serde_json::from_str::<Activity>(line) {
                Ok(a) => pending.push(a),
                Err(e) => tracing::warn!(error = %e, "skipping corrupted activity log entry"),
            }
        }
    }
    if !pending.is_empty() {
        tracing::info!(count = pending.len(), "loaded pending activity logs from disk");
    }
    let _ = STORE.set(Store { file: file.to_path_buf(), pending: Mutex::new(pending), dirty: AtomicBool::new(false) });
}

/// Records an activity entry.
pub fn record(a: Activity) {
    let Some(store) = STORE.get() else { return };
    let mut pending = store.pending.lock().expect("activity lock poisoned");
    if a.event.starts_with("server:sftp.")
        && let Some(last) = pending.iter_mut().rev().take(16).find(|p| can_merge(p, &a))
    {
        merge_files(last, &a);
        store.dirty.store(true, Ordering::Relaxed);
        return;
    }
    if pending.len() >= MAX_PENDING {
        pending.remove(0);
    }
    pending.push(a);
    store.dirty.store(true, Ordering::Relaxed);
}

fn can_merge(existing: &Activity, new: &Activity) -> bool {
    existing.event == new.event
        && existing.server == new.server
        && existing.user == new.user
        && existing.ip == new.ip
        && (new.timestamp - existing.timestamp).num_seconds() < AGGREGATION_WINDOW_SECS
        && existing.metadata.get("files").and_then(|f| f.as_array()).map(|f| f.len()).unwrap_or(0) < MAX_FILES_PER_ENTRY
        && new.metadata.get("files").is_some()
}

fn merge_files(existing: &mut Activity, new: &Activity) {
    let Some(new_files) = new.metadata.get("files").and_then(|f| f.as_array()).cloned() else { return };
    if let Some(obj) = existing.metadata.as_object_mut() {
        let files = obj.entry("files").or_insert_with(|| serde_json::Value::Array(vec![]));
        if let Some(arr) = files.as_array_mut() {
            for f in new_files {
                if !arr.contains(&f) {
                    arr.push(f);
                }
            }
        }
    }
}

fn persist(store: &Store) {
    if !store.dirty.swap(false, Ordering::Relaxed) {
        return;
    }
    let snapshot = store.pending.lock().expect("activity lock poisoned").clone();
    let mut out = String::with_capacity(snapshot.len() * 160);
    for a in &snapshot {
        if let Ok(s) = serde_json::to_string(a) {
            out.push_str(&s);
            out.push('\n');
        }
    }
    let tmp = store.file.with_extension("jsonl.tmp");
    let res = std::fs::write(&tmp, out).and_then(|_| std::fs::rename(&tmp, &store.file));
    if let Err(e) = res {
        store.dirty.store(true, Ordering::Relaxed);
        tracing::warn!(error = %e, file = %store.file.display(), "unable to persist activity logs");
    }
}

/// Sends pending entries to the Panel in batches.
pub async fn flush(client: &remote::Client) {
    let Some(store) = STORE.get() else { return };
    let batch_size = config::get().system.activity_send_count.max(1);
    loop {
        let batch: Vec<Activity> = {
            let pending = store.pending.lock().expect("activity lock poisoned");
            pending.iter().take(batch_size).cloned().collect()
        };
        if batch.is_empty() {
            break;
        }
        match client.send_activity_logs(&batch).await {
            Ok(()) => {
                let mut pending = store.pending.lock().expect("activity lock poisoned");
                let n = batch.len().min(pending.len());
                pending.drain(..n);
                store.dirty.store(true, Ordering::Relaxed);
                tracing::debug!(count = n, "sent activity logs to panel");
            }
            Err(e) => {
                tracing::warn!(error = %e, "unable to send activity logs to panel, will retry later");
                break;
            }
        }
        if batch.len() < batch_size {
            break;
        }
    }
    persist(store);
}

/// Spawns the background tasks persisting and delivering activity logs.
pub fn spawn(client: remote::Client, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut persist_tick = tokio::time::interval(Duration::from_secs(5));
        let send_every = Duration::from_secs(config::get().system.activity_send_interval.max(5));
        let mut send_tick = tokio::time::interval_at(tokio::time::Instant::now() + send_every, send_every);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    if let Some(store) = STORE.get() { persist(store); }
                    break;
                }
                _ = persist_tick.tick() => {
                    if let Some(store) = STORE.get() {
                        tokio::task::block_in_place(|| persist(store));
                    }
                }
                _ = send_tick.tick() => flush(&client).await,
            }
        }
    });
}

/// Persists pending entries synchronously (used on shutdown).
pub fn persist_now() {
    if let Some(store) = STORE.get() {
        store.dirty.store(true, Ordering::Relaxed);
        persist(store);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_sftp_events() {
        let mut a = Activity::new("s1", "server:sftp.write")
            .user(Some("u1"))
            .metadata(serde_json::json!({ "files": ["a.txt"] }));
        let b = Activity::new("s1", "server:sftp.write")
            .user(Some("u1"))
            .metadata(serde_json::json!({ "files": ["b.txt", "a.txt"] }));
        a.ip = "1.1.1.1".into();
        let mut b2 = b.clone();
        b2.ip = "1.1.1.1".into();
        assert!(can_merge(&a, &b2));
        merge_files(&mut a, &b2);
        assert_eq!(a.metadata["files"], serde_json::json!(["a.txt", "b.txt"]));
        assert!(!can_merge(&a, &b)); // different ip
    }
}
