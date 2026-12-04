use std::path::PathBuf;

use clap::Args;
use lers_storage::FsStore;

/// Storage directory argument.
#[derive(Debug, Args)]
pub(crate) struct StorageArgs {
    /// Storage directory for certificates and accounts
    #[arg(long, value_name = "DIR", default_value = ".lers")]
    storage: PathBuf,
}

impl StorageArgs {
    /// Opens the file store (the directory is created on first write).
    pub(crate) fn store(&self) -> FsStore {
        FsStore::new(&self.storage)
    }
}
