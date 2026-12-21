//! Activity log: user actions performed directly against the daemon (SFTP,
//! websocket console commands, power actions...) are buffered and periodically
//! delivered to the Panel.
//!
//! Entries are kept in memory and persisted to `<root>/activity.jsonl` so that
//! nothing is lost across restarts. SFTP events are aggregated (one entry per
//! user/server/event with the list of affected files) to avoid flooding the
//! Panel when a client uploads thousands of files.

use std::collections::VecDeque;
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
/// Window during which identical SFTP events are merged together, counted from
/// the first event of the entry (seconds).
const AGGREGATION_WINDOW_SECS: i64 = 60;

/// One activity entry, in the format the Panel expects in `/api/remote/activity`
/// (also the line format of the persisted file).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Activity {
    /// UUID of the user who performed the action (none for system actions).
    pub user: Option<String>,
    /// UUID of the server.
    pub server: String,
    /// Panel event name, e.g. `server:sftp.write` or `server:power.start`.
    pub event: String,
    /// Free form details; SFTP entries list the affected paths in `files`.
    #[serde(default)]
    pub metadata: serde_json::Value,
    /// Client address, empty when unknown.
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

    /// An empty user is stored as `None`.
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

/// A queued entry. The identifier lets `flush` remove exactly the entries the
/// Panel accepted, whatever happened to the queue during the request.
struct Entry {
    id: u64,
    /// Part of the batch being sent: no file is merged into it anymore, since
    /// the Panel would never see them.
    sending: bool,
    activity: Activity,
}

#[derive(Default)]
struct Queue {
    entries: VecDeque<Entry>,
    next_id: u64,
}

impl Queue {
    fn push(&mut self, activity: Activity) {
        // Panel unreachable for a long time: drop the oldest entry.
        if self.entries.len() >= MAX_PENDING {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry { id: self.next_id, sending: false, activity });
        self.next_id += 1;
    }
}

struct Store {
    file: PathBuf,
    /// Entries not yet accepted by the Panel, oldest first. New entries are
    /// appended (or merged into a recent one), the oldest are dropped past
    /// `MAX_PENDING`, and sent entries are removed by identifier.
    pending: Mutex<Queue>,
    /// Set whenever `pending` changes; cleared by `persist` when it writes.
    dirty: AtomicBool,
}

/// Set once by `init`. Until then `record` drops entries.
static STORE: OnceLock<Store> = OnceLock::new();

/// Loads persisted entries. Must be called once at boot.
///
/// Later calls are ignored. Lines that do not parse are skipped.
pub fn init(file: &Path) {
    let mut pending = Queue::default();
    if let Ok(raw) = std::fs::read_to_string(file) {
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            match serde_json::from_str::<Activity>(line) {
                Ok(a) => pending.push(a),
                Err(e) => tracing::warn!(error = %e, "skipping corrupted activity log entry"),
            }
        }
    }
    if !pending.entries.is_empty() {
        tracing::info!(count = pending.entries.len(), "loaded pending activity logs from disk");
    }
    let _ = STORE.set(Store { file: file.to_path_buf(), pending: Mutex::new(pending), dirty: AtomicBool::new(false) });
}

/// Records an activity entry. Only the queue is touched; persistence and
/// delivery happen in the background task.
pub fn record(a: Activity) {
    let Some(store) = STORE.get() else { return };
    let mut pending = store.pending.lock().expect("activity lock poisoned");
    // Only the 16 most recent entries are candidates for aggregation, which
    // bounds the work done under the lock.
    if a.event.starts_with("server:sftp.")
        && let Some(last) =
            pending.entries.iter_mut().rev().take(16).find(|e| !e.sending && can_merge(&e.activity, &a))
    {
        merge_files(&mut last.activity, &a);
        store.dirty.store(true, Ordering::Relaxed);
        return;
    }
    pending.push(a);
    store.dirty.store(true, Ordering::Relaxed);
}

/// Same event, server, user and address, within the aggregation window, and
/// both entries list files. The file limit is checked before merging, so an
/// entry can end up slightly above `MAX_FILES_PER_ENTRY`.
fn can_merge(existing: &Activity, new: &Activity) -> bool {
    existing.event == new.event
        && existing.server == new.server
        && existing.user == new.user
        && existing.ip == new.ip
        && (new.timestamp - existing.timestamp).num_seconds() < AGGREGATION_WINDOW_SECS
        && existing.metadata.get("files").and_then(|f| f.as_array()).map(|f| f.len()).unwrap_or(0) < MAX_FILES_PER_ENTRY
        && new.metadata.get("files").is_some()
}

/// Appends the files of `new` that `existing` does not list yet. The entry
/// keeps its original timestamp.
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

/// Rewrites the whole file when the queue changed since the last write, through
/// a temporary file and a rename so that readers never see a half written
/// file. Blocking I/O. Calls are serialised: they share the temporary file.
fn persist(store: &Store) {
    static WRITING: Mutex<()> = Mutex::new(());
    let _writing = WRITING.lock().unwrap_or_else(|e| e.into_inner());
    // Cleared before the snapshot: a change made meanwhile sets the flag again
    // and is written by the next call.
    if !store.dirty.swap(false, Ordering::Relaxed) {
        return;
    }
    let snapshot: Vec<Activity> = {
        let pending = store.pending.lock().expect("activity lock poisoned");
        pending.entries.iter().map(|e| e.activity.clone()).collect()
    };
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
        // Retried at the next tick.
        store.dirty.store(true, Ordering::Relaxed);
        tracing::warn!(error = %e, file = %store.file.display(), "unable to persist activity logs");
    }
}

/// Sends pending entries to the Panel in batches.
///
/// Entries leave the queue only once the Panel accepted them; on failure they
/// stay for the next interval. Only the task started by `spawn` calls this, so
/// two flushes never overlap.
pub async fn flush(client: &remote::Client) {
    let Some(store) = STORE.get() else { return };
    let batch_size = config::get().system.activity_send_count.max(1);
    loop {
        // A copy: the lock is not held while the request is in flight. The
        // entries are marked so that nothing is merged into them meanwhile.
        let (ids, batch): (Vec<u64>, Vec<Activity>) = {
            let mut pending = store.pending.lock().expect("activity lock poisoned");
            pending
                .entries
                .iter_mut()
                .take(batch_size)
                .map(|e| {
                    e.sending = true;
                    (e.id, e.activity.clone())
                })
                .unzip()
        };
        if batch.is_empty() {
            break;
        }
        let sent = client.send_activity_logs(&batch).await;
        let mut pending = store.pending.lock().expect("activity lock poisoned");
        match sent {
            Ok(()) => {
                // By identifier: entries may have been evicted meanwhile. `ids`
                // is sorted, identifiers being allocated in increasing order.
                pending.entries.retain(|e| ids.binary_search(&e.id).is_err());
                store.dirty.store(true, Ordering::Relaxed);
                tracing::debug!(count = batch.len(), "sent activity logs to panel");
            }
            Err(e) => {
                for entry in pending.entries.iter_mut().filter(|e| ids.binary_search(&e.id).is_ok()) {
                    entry.sending = false;
                }
                tracing::warn!(error = %e, "unable to send activity logs to panel, will retry later");
                break;
            }
        }
        drop(pending);
        // A short batch means the queue is drained.
        if batch.len() < batch_size {
            break;
        }
    }
    persist(store);
}

/// Spawns the background tasks persisting and delivering activity logs.
///
/// A single task: the file is persisted every 5 seconds (when changed) and
/// entries are sent every `system.activity_send_interval` seconds (at least 5,
/// read once), the first time after one full interval. On shutdown entries are
/// persisted, not sent: they are delivered after the next boot.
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
                    // Blocking write without moving to the blocking pool;
                    // requires the multi-threaded runtime.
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
///
/// Writes even if nothing changed.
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

    #[test]
    fn queue_bounded() {
        let mut q = Queue::default();
        for i in 0..MAX_PENDING + 2 {
            q.push(Activity::new(format!("s{i}"), "server:power.start"));
        }
        assert_eq!(q.entries.len(), MAX_PENDING);
        assert_eq!(q.entries.front().unwrap().activity.server, "s2");
        assert_eq!(q.entries.back().unwrap().id, (MAX_PENDING + 1) as u64);
    }
}
