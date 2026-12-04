//! The records that a provider created, kept until cleanup.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use lers_proto::{Dns01TxtValue, Fqdn};

/// Records that a provider created, so that cleanup can delete them by ID.
///
/// The list APIs of some providers show a new record only after a delay; DNSPod documents about
/// 30 seconds. Remembering the ID returned at creation lets cleanup delete a record that its list
/// does not show yet. Without an entry, for example after a restart, cleanup looks the record up.
#[derive(Debug)]
pub(crate) struct CreatedRecords<R> {
    records: Mutex<HashMap<(Fqdn, Dns01TxtValue), R>>,
}

impl<R> Default for CreatedRecords<R> {
    fn default() -> Self {
        Self {
            records: Mutex::new(HashMap::new()),
        }
    }
}

impl<R> CreatedRecords<R> {
    /// Remembers the record that holds `value` at `fqdn`.
    pub(crate) fn insert(&self, fqdn: &Fqdn, value: &Dns01TxtValue, record: R) {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((fqdn.clone(), value.clone()), record);
    }

    /// Forgets and returns the record that holds `value` at `fqdn`.
    pub(crate) fn take(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Option<R> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(fqdn.clone(), value.clone()))
    }
}
