use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use lers_proto::{Dns01TxtValue, Fqdn};
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::concurrency_policy::ConcurrencyPolicy;
use crate::dns_error::DnsError;
use crate::dns_provider::DnsProvider;
use crate::field_spec::FieldSpec;
use crate::provider_options::ProviderOptions;
use crate::provider_registry::ConfigurableProvider;

type RecordSet = BTreeMap<Fqdn, BTreeSet<Dns01TxtValue>>;

/// Configuration for the in-memory DNS provider.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryDnsConfig {
    /// Concurrency policy to simulate, which helps test concurrency scheduling.
    #[serde(default)]
    pub concurrency: ConcurrencyPolicy,
}

/// Provider that keeps TXT records in process memory for unit and integration tests.
///
/// Tests can assert on the currently live records. Clones share one record table: a test can keep
/// one clone for inspection and hand another to the solver.
#[derive(Clone, Debug, Default)]
pub struct MemoryDnsProvider {
    records: Arc<Mutex<RecordSet>>,
    concurrency: ConcurrencyPolicy,
}

impl MemoryDnsProvider {
    /// Creates an empty in-memory provider.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an in-memory provider that declares the given concurrency policy.
    #[must_use]
    pub fn with_concurrency_policy(concurrency: ConcurrencyPolicy) -> Self {
        Self {
            records: Arc::default(),
            concurrency,
        }
    }

    /// Returns the TXT values currently live under `fqdn`.
    pub async fn txt_values(&self, fqdn: &Fqdn) -> Vec<Dns01TxtValue> {
        self.records
            .lock()
            .await
            .get(fqdn)
            .map(|values| values.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns a snapshot of all records.
    pub async fn snapshot(&self) -> BTreeMap<Fqdn, BTreeSet<Dns01TxtValue>> {
        self.records.lock().await.clone()
    }

    /// Returns `true` if no live records remain.
    pub async fn is_empty(&self) -> bool {
        self.records.lock().await.is_empty()
    }
}

impl DnsProvider for MemoryDnsProvider {
    fn name(&self) -> &str {
        Self::KIND
    }

    fn concurrency_policy(&self) -> ConcurrencyPolicy {
        self.concurrency
    }

    async fn present(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        self.records
            .lock()
            .await
            .entry(fqdn.clone())
            .or_default()
            .insert(value.clone());
        Ok(())
    }

    async fn cleanup(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Result<(), DnsError> {
        let mut records = self.records.lock().await;
        if let Some(values) = records.get_mut(fqdn) {
            values.remove(value);
            if values.is_empty() {
                records.remove(fqdn);
            }
        }
        Ok(())
    }
}

impl ConfigurableProvider for MemoryDnsProvider {
    const KIND: &'static str = "memory";
    const DESCRIPTION: &'static str = "Keeps TXT records in process memory for tests and dry runs";
    const FIELDS: &'static [FieldSpec] = &[FieldSpec::optional(
        "concurrency",
        "Concurrency policy to simulate: parallel, keyed-by-zone or global-serial",
    )
    .with_default("parallel")];
    type Config = MemoryDnsConfig;

    fn from_config(config: Self::Config, _: &ProviderOptions) -> Result<Self, DnsError> {
        Ok(Self::with_concurrency_policy(config.concurrency))
    }
}
