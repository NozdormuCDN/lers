use std::fs::File;

/// Exclusive lock on the directory of an [`FsStore`](crate::FsStore), taken with
/// [`FsStore::try_lock`](crate::FsStore::try_lock). Dropping it releases the lock.
///
/// The lock is advisory: it keeps out the processes that take it too, such as the `lers`
/// commands and the daemon, but not programs that change the directory without it.
#[derive(Debug)]
#[must_use = "the lock is released as soon as it is dropped"]
pub struct StorageLock {
    /// The locked file; closing it releases the lock.
    _file: File,
}

impl StorageLock {
    /// Wraps a file on which this process holds an exclusive lock.
    pub(crate) fn new(file: File) -> Self {
        Self { _file: file }
    }
}
