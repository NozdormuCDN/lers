#[cfg(feature = "mtc")]
use lers_proto::CertificatePath;
use lers_proto::{AriCertId, RenewalInfo};
use lers_storage::{CertMetadata, StorageError};
use time::{Duration, OffsetDateTime};
#[cfg(feature = "mtc")]
use url::Url;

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
    /// The policy's [`renew_before`](crate::RenewalPolicy::renew_before) is not shorter than the
    /// certificate's lifetime, which would make every new certificate due at once, so the
    /// certificate is renewed by [`remaining_percent`](crate::RenewalPolicy::remaining_percent)
    /// instead. Reported by every check of such a certificate.
    RenewBeforeIgnored {
        /// The policy's lead time.
        renew_before: Duration,
        /// The certificate's lifetime.
        lifetime: Duration,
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
    /// is not called again for it. With the `mtc` feature, this is also reported when the hook
    /// fails for a new version that adds a downloaded optional alternate chain.
    DeployFailed {
        /// Cause of the failure.
        error: &'event BoxError,
    },
    /// An optional alternate chain of the certificate (draft-ietf-plants-merkle-tree-certs-09
    /// §9.1), such as its landmark-relative form, was downloaded and saved with it.
    #[cfg(feature = "mtc")]
    AlternateDownloaded {
        /// URL of the chain.
        url: &'event Url,
        /// The chain, with the certificate properties that came with it.
        path: &'event CertificatePath,
    },
    /// The CA does not have an optional alternate chain ready yet (HTTP 202).
    #[cfg(feature = "mtc")]
    AlternatePending {
        /// URL of the chain.
        url: &'event Url,
        /// When the renewer asks again.
        next_attempt: OffsetDateTime,
    },
    /// Downloading an optional alternate chain failed, for example because the CA sent a chain
    /// for another key or other names.
    #[cfg(feature = "mtc")]
    AlternateFailed {
        /// URL of the chain.
        url: &'event Url,
        /// Cause of the failure.
        error: &'event CoreError,
        /// When the renewer tries again.
        next_attempt: OffsetDateTime,
    },
    /// A downloaded optional alternate chain could not be saved with the certificate.
    #[cfg(feature = "mtc")]
    AlternateNotSaved {
        /// URL of the chain.
        url: &'event Url,
        /// Cause of the failure.
        error: &'event StorageError,
        /// When the renewer downloads the chain again.
        next_attempt: OffsetDateTime,
    },
}
