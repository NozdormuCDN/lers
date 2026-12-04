use lers_proto::{AriCertId, RenewalInfo};
use lers_storage::{CertMetadata, StorageError};
use time::OffsetDateTime;

use crate::core_error::{BoxError, CoreError};
use crate::issue_event::IssueEvent;
use crate::renewal_policy::RenewalReason;

/// Why a [`Renewer`](crate::Renewer) issues a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RenewalTrigger {
    /// No certificate is stored yet.
    Missing,
    /// The certificate is due for renewal.
    Due(RenewalReason),
    /// The caller renews although the certificate is not due, or while earlier failures delay
    /// the next attempt.
    Forced,
}

/// Progress reported by [`Renewer`](crate::Renewer).
#[derive(Debug)]
#[non_exhaustive]
pub enum RenewalEvent<'event> {
    /// A version of the certificate not published before went to its
    /// [`CertWatch`](crate::CertWatch): the stored one at the first check, then every new one.
    Published {
        /// Metadata of the published certificate.
        metadata: &'event CertMetadata,
    },
    /// The stored certificate could not be published, for example because its private key does
    /// not match it.
    PublishFailed {
        /// Cause of the failure.
        error: &'event CoreError,
    },
    /// The saved renewal state could not be read, so the renewer starts over.
    StateUnreadable {
        /// Cause of the failure.
        error: &'event StorageError,
    },
    /// The renewal state could not be saved; after a restart, ARI polling and failure backoff
    /// start over.
    StateNotSaved {
        /// Cause of the failure.
        error: &'event StorageError,
    },
    /// The CA's ARI response was fetched (RFC 9773).
    RenewalInfoFetched {
        /// The response.
        renewal_info: &'event RenewalInfo,
        /// When the renewer fetches it again.
        next_fetch: OffsetDateTime,
    },
    /// The CA's ARI response was unusable because its window does not end after it starts, so
    /// it counts as a failed fetch.
    RenewalInfoInvalid {
        /// When the renewer fetches it again.
        next_fetch: OffsetDateTime,
    },
    /// Fetching the CA's ARI response failed; the window fetched before, if any, stays in use.
    RenewalInfoFailed {
        /// Cause of the failure.
        error: &'event CoreError,
        /// When the renewer fetches it again.
        next_fetch: OffsetDateTime,
    },
    /// Issuance starts.
    Renewing {
        /// Why the certificate is issued.
        trigger: RenewalTrigger,
        /// ARI CertID of the certificate being replaced, if the order names it.
        replaces: Option<&'event AriCertId>,
    },
    /// Progress of the issuance.
    Issue(&'event IssueEvent<'event>),
    /// The new certificate was saved.
    Renewed {
        /// Metadata of the new certificate.
        metadata: &'event CertMetadata,
    },
    /// The deploy hook failed. The new certificate is saved and published anyway, and the hook
    /// is not called again for it.
    DeployFailed {
        /// Cause of the failure.
        error: &'event BoxError,
    },
}
