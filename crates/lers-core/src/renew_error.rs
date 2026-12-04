use lers_storage::StorageError;
use thiserror::Error;

use crate::issue_error::IssueError;

/// Error returned by [`Renewer`](crate::Renewer).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RenewError {
    /// Reading or saving the certificate failed.
    #[error("failed to read or save the certificate")]
    Storage(#[source] StorageError),
    /// Issuing the certificate failed.
    #[error("failed to issue the certificate")]
    Issue(#[source] IssueError),
}
