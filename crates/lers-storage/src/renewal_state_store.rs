use crate::cert_name::CertName;
use crate::renewal_state::RenewalState;
use crate::storage_error::StorageError;

/// Store for the [`RenewalState`] of certificates.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot store renewal state",
    label = "a renewal state store is required here",
    note = "implement `load_renewal_state` and `save_renewal_state`",
    note = "built-in stores: `MemoryStore` and `FsStore`"
)]
pub trait RenewalStateStore: Send + Sync {
    /// Loads the renewal state of a certificate, returning `Ok(None)` if none was saved.
    fn load_renewal_state(
        &self,
        name: &CertName,
    ) -> impl Future<Output = Result<Option<RenewalState>, StorageError>> + Send;

    /// Atomically saves (or replaces) the renewal state of a certificate.
    fn save_renewal_state(
        &self,
        name: &CertName,
        state: &RenewalState,
    ) -> impl Future<Output = Result<(), StorageError>> + Send;
}
