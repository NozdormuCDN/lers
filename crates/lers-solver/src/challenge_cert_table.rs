use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use rustls::sign::CertifiedKey;

use crate::solver_error::SolverError;

/// TLS-ALPN-01 challenge certificate table, mapping SNI to certificate.
///
/// Solvers write to it and the resolver reads from it.
#[derive(Clone, Debug, Default)]
pub(crate) struct ChallengeCertTable {
    entries: Arc<RwLock<HashMap<String, Arc<CertifiedKey>>>>,
}

impl ChallengeCertTable {
    pub(crate) fn insert(
        &self,
        server_name: String,
        certified_key: Arc<CertifiedKey>,
    ) -> Result<(), SolverError> {
        let mut entries = self
            .entries
            .write()
            .map_err(|_| SolverError::PoisonedTable)?;
        entries.insert(server_name, certified_key);
        Ok(())
    }

    /// Removes the entry only if it still holds the same certificate.
    ///
    /// Concurrent challenges for the same name therefore cannot remove each other's certificates.
    pub(crate) fn remove(
        &self,
        server_name: &str,
        certified_key: &Arc<CertifiedKey>,
    ) -> Result<(), SolverError> {
        let mut entries = self
            .entries
            .write()
            .map_err(|_| SolverError::PoisonedTable)?;
        if let Some(current) = entries.get(server_name)
            && Arc::ptr_eq(current, certified_key)
        {
            entries.remove(server_name);
        }
        Ok(())
    }

    /// Returns `None` if the lock is poisoned, so this validation fails instead of panicking.
    pub(crate) fn get(&self, server_name: &str) -> Option<Arc<CertifiedKey>> {
        self.entries.read().ok()?.get(server_name).cloned()
    }
}
