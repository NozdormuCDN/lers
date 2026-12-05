use std::path::PathBuf;

use clap::Args;
use lers_storage::{FsStore, StorageError, StorageLock};

use crate::cli_error::CliError;

/// Storage directory argument.
#[derive(Debug, Args)]
pub(crate) struct StorageArgs {
    /// Storage directory for certificates and accounts
    #[arg(long, value_name = "DIR", default_value = ".lers")]
    storage: PathBuf,
}

impl StorageArgs {
    /// Opens the file store for reading (the directory is created on first write).
    pub(crate) fn store(&self) -> FsStore {
        FsStore::new(&self.storage)
    }

    /// Opens the file store and takes its lock, so that no other `lers` process, such as the
    /// daemon, changes the store until the lock is dropped.
    pub(crate) async fn lock(&self) -> Result<(FsStore, StorageLock), CliError> {
        let store = self.store();
        let lock = lock(&store).await?;
        Ok((store, lock))
    }
}

/// Takes the lock of `store` without waiting; see [`FsStore::try_lock`].
pub(crate) async fn lock(store: &FsStore) -> Result<StorageLock, CliError> {
    store.try_lock().await.map_err(|error| match error {
        StorageError::Locked { path } => CliError::StorageLocked { path },
        error => CliError::Storage(error),
    })
}
