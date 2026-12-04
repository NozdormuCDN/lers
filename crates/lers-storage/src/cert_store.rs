use crate::cert_name::CertName;
use crate::certificate_bundle::CertificateBundle;
use crate::storage_error::StorageError;

/// Certificate store.
#[diagnostic::on_unimplemented(
    message = "`{Self}` 没有实现 `lers_storage::CertStore` / `{Self}` cannot store certificates",
    label = "这里需要证书存储 / a certificate store is required here",
    note = "实现 `load_certificate`、`save_certificate` 与 `list_certificates`；保存必须原子，读取方不能看到私钥与证书链不匹配的中间状态 / saves must be atomic so readers never observe a key/chain mismatch",
    note = "内置实现：`MemoryStore`、`FsStore` / built-in stores: `MemoryStore`, `FsStore`"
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
