use lers_proto::RenewalInfo;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
#[cfg(feature = "mtc")]
use url::Url;

/// What a renewer remembers about one certificate between checks.
///
/// It holds the CA's latest ARI response and when to fetch it again (RFC 9773 §4.3), the random
/// value that picks the renewal time inside the suggested window, and the consecutive failures
/// that delay the next attempt. With the `mtc` feature, it also holds when to try again to
/// download each optional alternate chain that the CA does not have ready yet. Persisting it
/// keeps polling and backoff intact across restarts.
///
/// The state belongs to the certificate whose serial number is
/// [`serial_hex`](Self::serial_hex). A renewer starts over when the stored certificate has
/// another serial number, for example after it was replaced by another program.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct RenewalState {
    /// Serial number of the certificate the state belongs to, in the format of
    /// [`CertMetadata::serial_hex`](crate::CertMetadata::serial_hex); `None` while no certificate
    /// has been issued.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    /// Random value that picks the renewal time inside the ARI window, kept so that every check
    /// picks the same time.
    pub entropy: u64,
    /// The CA's latest usable ARI response for the certificate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renewal_info: Option<RenewalInfo>,
    /// When to fetch the ARI response again; `None` to fetch it at the next check.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_renewal_info_fetch: Option<OffsetDateTime>,
    /// Consecutive failed ARI fetches.
    pub renewal_info_failures: u32,
    /// Consecutive failed renewal attempts.
    pub failures: u32,
    /// Earliest time of the next renewal attempt after a failure.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub retry_at: Option<OffsetDateTime>,
    /// Whether the CA chose [`retry_at`](Self::retry_at) with `Retry-After`, as it does for
    /// `rateLimited` errors, rather than the renewer's own backoff.
    pub retry_at_from_ca: bool,
    /// The most recent failed renewal attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<RenewalFailure>,
    /// When to try again to download the certificate's optional alternate chains
    /// (draft-ietf-plants-merkle-tree-certs-09 §9.1) after earlier attempts; a chain that is not
    /// listed is downloaded at the next check.
    #[cfg(feature = "mtc")]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alternate_downloads: Vec<AlternateDownload>,
}

/// A failed renewal attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RenewalFailure {
    /// When the attempt failed.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Why it failed, including the causes.
    pub message: String,
}

impl RenewalFailure {
    /// Records a failure at `at`.
    #[must_use]
    pub fn new(at: OffsetDateTime, message: String) -> Self {
        Self { at, message }
    }
}

/// When a renewer tries again to download an optional alternate chain.
#[cfg(feature = "mtc")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AlternateDownload {
    /// URL of the chain.
    pub url: Url,
    /// When to try again.
    #[serde(with = "time::serde::rfc3339")]
    pub next_attempt: OffsetDateTime,
    /// Consecutive failed attempts. Answers that the chain is not ready yet do not count.
    pub failures: u32,
}

#[cfg(feature = "mtc")]
impl AlternateDownload {
    /// Schedules the next attempt to download the chain from `url` at `next_attempt`, after
    /// `failures` consecutive failed attempts.
    #[must_use]
    pub fn new(url: Url, next_attempt: OffsetDateTime, failures: u32) -> Self {
        Self {
            url,
            next_attempt,
            failures,
        }
    }
}
