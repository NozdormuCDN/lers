//! Locks that are taken by key.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

/// A lock for each key, so that work on one key waits only for other work on the same key.
///
/// The lock of a key exists while someone holds it or waits for it.
#[derive(Debug)]
pub(crate) struct KeyedMutex<K> {
    entries: Mutex<HashMap<K, Entry>>,
}

/// The lock of a key, and the number of guards that hold it or wait for it.
#[derive(Debug, Default)]
struct Entry {
    lock: Arc<AsyncMutex<()>>,
    users: usize,
}

impl<K> Default for KeyedMutex<K> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl<K: Clone + Eq + Hash> KeyedMutex<K> {
    /// Waits until no one else holds the lock of `key`, and holds it until the returned guard is
    /// dropped.
    pub(crate) async fn lock(&self, key: &K) -> KeyGuard<'_, K> {
        let lock = {
            let mut entries = self.entries();
            let entry = entries.entry(key.clone()).or_default();
            entry.users += 1;
            Arc::clone(&entry.lock)
        };
        // The guard counts as a user from here on, so that the entry goes away even if this
        // future is dropped while it waits.
        let mut guard = KeyGuard {
            owner: self,
            key: key.clone(),
            held: None,
        };
        guard.held = Some(lock.lock_owned().await);
        guard
    }
}

impl<K> KeyedMutex<K> {
    fn entries(&self) -> MutexGuard<'_, HashMap<K, Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Holds the lock of a key until it is dropped.
pub(crate) struct KeyGuard<'a, K: Eq + Hash> {
    owner: &'a KeyedMutex<K>,
    key: K,
    /// The lock, once it is acquired.
    held: Option<OwnedMutexGuard<()>>,
}

impl<K: Eq + Hash> Drop for KeyGuard<'_, K> {
    fn drop(&mut self) {
        drop(self.held.take());
        let mut entries = self.owner.entries();
        if let Some(entry) = entries.get_mut(&self.key) {
            entry.users -= 1;
            if entry.users == 0 {
                entries.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    /// Long enough for a free lock to be taken: with the clock paused, a lock that is held makes
    /// the wait time out at once.
    const WAIT: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn a_key_is_held_by_one_guard_at_a_time() {
        let locks = KeyedMutex::default();
        let first = locks.lock(&"a").await;

        assert!(
            timeout(WAIT, locks.lock(&"a")).await.is_err(),
            "the lock of `a` is held"
        );
        let other = timeout(WAIT, locks.lock(&"b"))
            .await
            .expect("the lock of `b` is free");
        drop(first);
        let second = timeout(WAIT, locks.lock(&"a"))
            .await
            .expect("the lock of `a` is free again");

        drop((other, second));
        assert!(locks.entries().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_lock_of_a_key_goes_away_when_no_one_needs_it() {
        let locks = KeyedMutex::default();
        let held = locks.lock(&"a").await;
        // A wait that gives up no longer counts.
        assert!(timeout(WAIT, locks.lock(&"a")).await.is_err());
        assert_eq!(locks.entries()[&"a"].users, 1);

        drop(held);

        assert!(locks.entries().is_empty());
    }
}
