use crate::account_id::AccountId;
use crate::storage_error::StorageError;
use crate::stored_account::StoredAccount;

/// ACME account store.
#[diagnostic::on_unimplemented(
    message = "`{Self}` 没有实现 `lers_storage::AccountStore` / `{Self}` cannot store ACME accounts",
    label = "这里需要账户存储 / an account store is required here",
    note = "内置实现：`MemoryStore`、`FsStore` / built-in stores: `MemoryStore`, `FsStore`"
)]
pub trait AccountStore: Send + Sync {
    /// Loads an account, returning `Ok(None)` if it does not exist.
    fn load_account(
        &self,
        id: &AccountId,
    ) -> impl Future<Output = Result<Option<StoredAccount>, StorageError>> + Send;

    /// Saves (or overwrites) an account.
    fn save_account(
        &self,
        id: &AccountId,
        account: &StoredAccount,
    ) -> impl Future<Output = Result<(), StorageError>> + Send;
}
