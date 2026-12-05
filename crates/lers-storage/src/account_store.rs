use crate::account_id::AccountId;
use crate::storage_error::StorageError;
use crate::stored_account::StoredAccount;

/// ACME account store.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot store ACME accounts",
    label = "an account store is required here",
    note = "implement `load_account` and `save_account`",
    note = "built-in stores: `MemoryStore` and `FsStore`"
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
