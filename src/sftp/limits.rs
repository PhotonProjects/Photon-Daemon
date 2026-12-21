//! Concurrent connection counters (per IP while authenticating, per user once
//! logged in). A slot is held by a [`Slot`] guard and released on drop.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};

/// Number of slots in use per key. Shared through an `Arc` because every
/// [`Slot`] keeps a reference to release itself.
pub(crate) struct Counter<K: Hash + Eq + Clone> {
    /// Keys are removed when their count drops to zero, so the map only holds
    /// keys with live slots instead of every address that ever connected.
    counts: Mutex<HashMap<K, u32>>,
}

impl<K: Hash + Eq + Clone> Default for Counter<K> {
    fn default() -> Self {
        Self { counts: Mutex::new(HashMap::new()) }
    }
}

impl<K: Hash + Eq + Clone> Counter<K> {
    /// Takes a slot for `key`, unless `max` (0 = unlimited) slots are already
    /// in use.
    pub fn acquire(self: &Arc<Self>, key: K, max: u32) -> Option<Slot<K>> {
        // A poisoned lock is recovered: each update is a single integer change,
        // so the map stays consistent even if a holder panicked.
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(key.clone()).or_insert(0);
        if max > 0 && *count >= max {
            return None;
        }
        *count += 1;
        Some(Slot { counter: self.clone(), key: Some(key) })
    }

    #[cfg(test)]
    pub fn current(&self, key: &K) -> u32 {
        self.counts.lock().unwrap().get(key).copied().unwrap_or(0)
    }

    fn release(&self, key: &K) {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(key);
            }
        }
    }
}

/// A slot taken in a [`Counter`].
pub(crate) struct Slot<K: Hash + Eq + Clone> {
    counter: Arc<Counter<K>>,
    /// Always `Some` until `drop` moves the key out.
    key: Option<K>,
}

impl<K: Hash + Eq + Clone> Drop for Slot<K> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.counter.release(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_and_releases() {
        let c: Arc<Counter<String>> = Arc::default();
        let a = c.acquire("u".into(), 2).unwrap();
        let b = c.acquire("u".into(), 2).unwrap();
        assert!(c.acquire("u".into(), 2).is_none());
        assert!(c.acquire("other".into(), 2).is_some());
        drop(a);
        assert_eq!(c.current(&"u".to_string()), 1);
        let _a = c.acquire("u".into(), 2).unwrap();
        drop(b);
        // Unlimited.
        let many: Vec<_> = (0..10).map(|_| c.acquire("x".into(), 0).unwrap()).collect();
        assert_eq!(c.current(&"x".to_string()), 10);
        drop(many);
        assert_eq!(c.current(&"x".to_string()), 0);
        assert!(c.counts.lock().unwrap().get("x").is_none());
    }
}
