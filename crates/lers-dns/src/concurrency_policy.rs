use serde::{Deserialize, Serialize};

/// Concurrency policy for presenting and cleaning up challenges.
///
/// Replaces a "global serial" boolean switch: many DNS APIs only have write conflicts within the
/// same zone, so locking per zone is enough and not every domain has to wait in one queue.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ConcurrencyPolicy {
    /// Fully parallel (the default).
    #[default]
    Parallel,
    /// Serial within a DNS zone, parallel across zones.
    KeyedByZone,
    /// All challenges are serialized globally.
    GlobalSerial,
}
