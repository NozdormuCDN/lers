use std::collections::HashMap;
use std::sync::Arc;

use lers_dns::ConcurrencyPolicy;
use lers_proto::Fqdn;
use tokio::sync::{Mutex, OwnedMutexGuard};

/// Limiter that hands out concurrency permits according to [`ConcurrencyPolicy`].
///
/// Clones share the same set of locks. `KeyedByZone` keeps one `tokio::sync::Mutex` per zone;
/// idle zone locks are reclaimed on the next acquisition, so the table never grows unbounded.
#[derive(Clone, Debug, Default)]
pub struct ConcurrencyLimiter {
    state: Arc<LimiterState>,
}

#[derive(Debug, Default)]
struct LimiterState {
    global: Arc<Mutex<()>>,
    zones: Mutex<HashMap<Fqdn, Arc<Mutex<()>>>>,
}

impl ConcurrencyLimiter {
    /// Creates a limiter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquires a permit according to `policy`.
    ///
    /// A `zone` of `None` means the zone is unknown. `KeyedByZone` then falls back to global
    /// serialization: better slow than concurrently modifying what may be the same zone. Do not
    /// acquire another permit from the same limiter while holding one, or it will deadlock.
    pub async fn acquire(
        &self,
        policy: ConcurrencyPolicy,
        zone: Option<&Fqdn>,
    ) -> ConcurrencyPermit {
        let lock = match policy {
            ConcurrencyPolicy::Parallel => return ConcurrencyPermit { guard: None },
            ConcurrencyPolicy::KeyedByZone if let Some(zone) = zone => self.zone_lock(zone).await,
            ConcurrencyPolicy::KeyedByZone | ConcurrencyPolicy::GlobalSerial => {
                Arc::clone(&self.state.global)
            }
            // Future policies fall back to global serial, the most conservative choice.
            _ => Arc::clone(&self.state.global),
        };
        ConcurrencyPermit {
            guard: Some(lock.lock_owned().await),
        }
    }

    async fn zone_lock(&self, zone: &Fqdn) -> Arc<Mutex<()>> {
        let mut zones = self.state.zones.lock().await;
        // A lock held only by the table itself is unused: permits and waiters each hold an `Arc`.
        zones.retain(|_, lock| Arc::strong_count(lock) > 1);
        Arc::clone(zones.entry(zone.clone()).or_default())
    }
}

/// Concurrency permit, released when dropped.
#[derive(Debug)]
#[must_use = "the permit is released as soon as it is dropped"]
pub struct ConcurrencyPermit {
    guard: Option<OwnedMutexGuard<()>>,
}

impl ConcurrencyPermit {
    /// Returns `true` if the permit actually holds a mutex; always `false` for `Parallel`.
    #[must_use]
    pub fn is_exclusive(&self) -> bool {
        self.guard.is_some()
    }
}
