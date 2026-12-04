use std::time::Duration;

/// DNS record propagation metadata, declared by providers and used by the orchestration layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Propagation {
    /// Maximum time to wait for the record to take effect on the authoritative servers.
    pub timeout: Duration,
    /// Interval between polls of the authoritative servers.
    pub polling_interval: Duration,
    /// TTL in seconds used when writing the TXT record.
    pub ttl: u32,
}

impl Default for Propagation {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(120),
            polling_interval: Duration::from_secs(2),
            ttl: 120,
        }
    }
}
