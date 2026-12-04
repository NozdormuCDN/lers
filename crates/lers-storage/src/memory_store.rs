use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::sync::RwLock;

use crate::account_id::AccountId;
use crate::account_store::AccountStore;
use crate::cert_name::CertName;
use crate::cert_store::CertStore;
use crate::certificate_bundle::CertificateBundle;
use crate::renewal_state::RenewalState;
use crate::renewal_state_store::RenewalStateStore;
use crate::storage_error::StorageError;
use crate::stored_account::StoredAccount;

/// In-process store; clones share the same data.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    accounts: Arc<RwLock<BTreeMap<AccountId, StoredAccount>>>,
    certificates: Arc<RwLock<BTreeMap<CertName, CertificateBundle>>>,
    renewal_states: Arc<RwLock<BTreeMap<CertName, RenewalState>>>,
}

impl MemoryStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl AccountStore for MemoryStore {
    async fn load_account(&self, id: &AccountId) -> Result<Option<StoredAccount>, StorageError> {
        Ok(self.accounts.read().await.get(id).cloned())
    }

    async fn save_account(
        &self,
        id: &AccountId,
        account: &StoredAccount,
    ) -> Result<(), StorageError> {
        self.accounts
            .write()
            .await
            .insert(id.clone(), account.clone());
        Ok(())
    }
}

impl CertStore for MemoryStore {
    async fn load_certificate(
        &self,
        name: &CertName,
    ) -> Result<Option<CertificateBundle>, StorageError> {
        Ok(self.certificates.read().await.get(name).cloned())
    }

    async fn save_certificate(&self, bundle: &CertificateBundle) -> Result<(), StorageError> {
        self.certificates
            .write()
            .await
            .insert(bundle.name().clone(), bundle.clone());
        Ok(())
    }

    async fn list_certificates(&self) -> Result<Vec<CertName>, StorageError> {
        Ok(self.certificates.read().await.keys().cloned().collect())
    }
}

impl RenewalStateStore for MemoryStore {
    async fn load_renewal_state(
        &self,
        name: &CertName,
    ) -> Result<Option<RenewalState>, StorageError> {
        Ok(self.renewal_states.read().await.get(name).cloned())
    }

    async fn save_renewal_state(
        &self,
        name: &CertName,
        state: &RenewalState,
    ) -> Result<(), StorageError> {
        self.renewal_states
            .write()
            .await
            .insert(name.clone(), state.clone());
        Ok(())
    }
}
