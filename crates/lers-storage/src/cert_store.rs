use crate::cert_name::CertName;
use crate::certificate_bundle::CertificateBundle;
use crate::storage_error::StorageError;

/// Certificate store.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot store certificates",
    label = "a certificate store is required here",
    note = "implement `load_certificate`, `save_certificate` and `list_certificates`; a save must be atomic, so that readers never see a private key and a chain that do not match",
    note = "built-in stores: `MemoryStore` and `FsStore`"
)]
pub trait CertStore: Send + Sync {
    /// Loads a certificate, returning `Ok(None)` if it does not exist.
    fn load_certificate(
        &self,
        name: &CertName,
    ) -> impl Future<Output = Result<Option<CertificateBundle>, StorageError>> + Send;

    /// Atomically saves (or replaces) a certificate.
    fn save_certificate(
        &self,
        bundle: &CertificateBundle,
    ) -> impl Future<Output = Result<(), StorageError>> + Send;

    /// Lists the saved certificates, sorted by name.
    fn list_certificates(&self)
    -> impl Future<Output = Result<Vec<CertName>, StorageError>> + Send;
}
