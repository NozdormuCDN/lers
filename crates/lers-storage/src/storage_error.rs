use std::io;
use std::path::PathBuf;

use lers_proto::ProtoError;
use thiserror::Error;

/// Error returned by the storage layer.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StorageError {
    /// A name cannot safely be used as a storage key (directory name).
    #[error("`{input}` is not a valid {kind}: {reason}")]
    InvalidName {
        /// What the name is used for, for example "certificate name".
        kind: &'static str,
        /// The original input.
        input: String,
        /// Why the name was rejected.
        reason: &'static str,
    },
    /// The certificate chain is empty or cannot be parsed.
    #[error("invalid certificate: {reason}")]
    InvalidCertificate {
        /// Description of the failure.
        reason: String,
    },
    /// Reading from or writing to the file system failed.
    #[error("failed to read or write `{}`", .path.display())]
    Io {
        /// Path where the error occurred.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Stored content cannot be parsed.
    #[error("contents of `{}` are corrupted: {reason}", .path.display())]
    Corrupted {
        /// Path where the error occurred.
        path: PathBuf,
        /// Description of the failure.
        reason: String,
    },
    /// Another process holds the lock on the storage directory; see
    /// [`FsStore::try_lock`](crate::FsStore::try_lock).
    #[error("storage directory `{}` is in use by another process", .path.display())]
    Locked {
        /// The storage directory.
        path: PathBuf,
    },
    /// Serializing metadata failed.
    #[error("failed to serialize metadata")]
    Encode(#[source] serde_json::Error),
    /// A background blocking task terminated abnormally.
    #[error("background storage task terminated abnormally")]
    TaskFailed,
    /// A protocol primitive is invalid.
    #[error(transparent)]
    Proto(#[from] ProtoError),
}
