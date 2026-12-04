use std::time::Duration;

use lers_core::{CoreError, RenewalReason};
use lers_storage::{CertMetadata, CertName, StorageError};
use time::OffsetDateTime;

use crate::cli_error::CliError;

/// Events the daemon reports to its event hook.
#[derive(Debug)]
pub(crate) enum DaemonEvent<'event> {
    /// Startup finished.
    Started {
        /// Number of managed certificates.
        certificates: usize,
    },
    /// A new certificate was read (for the first time or with a changed serial number) and
    /// published to the hot-reload channel.
    CertificatePublished {
        /// Certificate name.
        name: &'event CertName,
        /// Certificate metadata.
        metadata: &'event CertMetadata,
    },
    /// The certificate is not in storage yet.
    CertificateMissing {
        /// Certificate name.
        name: &'event CertName,
    },
    /// The certificate could not be published (for example, the private key does not match it).
    PublishFailed {
        /// Certificate name.
        name: &'event CertName,
        /// Cause of the failure.
        error: &'event CoreError,
    },
    /// Reading the certificate failed.
    StorageFailed {
        /// Certificate name.
        name: &'event CertName,
        /// Cause of the failure.
        error: &'event StorageError,
    },
    /// A renewal was scheduled.
    RenewalScheduled {
        /// Certificate name.
        name: &'event CertName,
        /// Scheduled time.
        at: OffsetDateTime,
        /// Reason for the renewal.
        reason: RenewalReason,
    },
    /// The certificate needs renewal now.
    RenewalDue {
        /// Certificate name.
        name: &'event CertName,
        /// Reason for the renewal.
        reason: RenewalReason,
    },
    /// The configuration was reloaded.
    ConfigReloaded {
        /// Number of managed certificates.
        certificates: usize,
    },
    /// Reloading failed; the old configuration stays in use.
    ConfigReloadFailed {
        /// Cause of the failure.
        error: &'event CliError,
    },
    /// A shutdown signal arrived; waiting for cleanup tasks.
    Stopping,
    /// Cleanup tasks timed out.
    CleanupTimedOut {
        /// The timeout that elapsed.
        timeout: Duration,
    },
}
