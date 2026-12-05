use std::net::SocketAddr;
use std::time::Duration;

use lers_core::{RenewError, RenewalEvent, RenewalReason};
use lers_storage::{AccountId, StorageError};
use time::OffsetDateTime;
use url::Url;

use crate::cli_error::CliError;

/// Events the daemon reports to its event hook.
///
/// The events about one certificate, from [`Renewal`](Self::Renewal) to
/// [`BackoffLifted`](Self::BackoffLifted), are reported inside a `renew` span that names the
/// certificate, like the logs of the libraries during its check.
#[derive(Debug)]
pub(crate) enum DaemonEvent<'event> {
    /// Startup finished.
    Started {
        /// Number of tenants.
        tenants: usize,
        /// Number of managed certificates.
        certificates: usize,
        /// Address of the standalone HTTP-01 server, if one runs.
        http01: Option<SocketAddr>,
        /// Address of the standalone TLS-ALPN-01 listener, if one runs.
        tls_alpn01: Option<SocketAddr>,
    },
    /// Another process, such as a `lers` command, holds the storage lock; the round waits for
    /// it.
    StorageBusy,
    /// The storage lock cannot be taken, so the round is skipped.
    StorageLockFailed {
        /// Cause of the failure.
        error: &'event StorageError,
        /// When the next round starts at the earliest.
        retry_at: OffsetDateTime,
    },
    /// A tenant's saved account changed, as after `lers account key-rollover`, so the tenant
    /// connects again.
    AccountChanged {
        /// Tenant name.
        tenant: &'event AccountId,
    },
    /// A tenant's saved account cannot be read; the daemon keeps the account it is connected to.
    AccountUnreadable {
        /// Tenant name.
        tenant: &'event AccountId,
        /// Cause of the failure.
        error: &'event CliError,
    },
    /// A tenant's saved account was restored.
    AccountRestored {
        /// Tenant name.
        tenant: &'event AccountId,
        /// Account URL.
        url: &'event Url,
    },
    /// A tenant had no saved account, so one was registered and saved.
    AccountRegistered {
        /// Tenant name.
        tenant: &'event AccountId,
        /// Account URL.
        url: &'event Url,
    },
    /// A restored account got its tenant's contact, at the CA and in storage.
    ContactUpdated {
        /// Tenant name.
        tenant: &'event AccountId,
        /// The new contact.
        contact: &'event [Url],
    },
    /// The contact of a restored account could not be updated. The next attempt comes when the
    /// account connects again, as after a reload.
    ContactNotUpdated {
        /// Tenant name.
        tenant: &'event AccountId,
        /// Cause of the failure.
        error: &'event CliError,
    },
    /// A tenant's account could not be restored or registered; its certificates wait.
    TenantFailed {
        /// Tenant name.
        tenant: &'event AccountId,
        /// Cause of the failure.
        error: &'event CliError,
        /// When the daemon tries again.
        retry_at: OffsetDateTime,
    },
    /// Progress of a certificate's check.
    Renewal(&'event RenewalEvent<'event>),
    /// The certificate is not due yet. Reported when the time changes.
    RenewalScheduled {
        /// When the certificate becomes due.
        at: OffsetDateTime,
        /// What determined the time.
        reason: RenewalReason,
    },
    /// The certificate is due, but earlier failures delay the next attempt. Reported when the
    /// time changes.
    BackingOff {
        /// Earliest time of the next attempt.
        until: OffsetDateTime,
    },
    /// The check or the renewal failed.
    CheckFailed {
        /// Cause of the failure.
        error: &'event RenewError,
        /// Earliest time of the next attempt.
        retry_at: OffsetDateTime,
    },
    /// The certificate just issued is due for renewal already, so it is checked again later
    /// rather than renewed in a loop.
    DueAfterRenewal {
        /// When the certificate is checked again.
        next_check: OffsetDateTime,
    },
    /// A reload lifted the delay that earlier failures put on the next attempt.
    BackoffLifted,
    /// A reload could not lift the delay that earlier failures put on the next attempt.
    BackoffNotLifted {
        /// Cause of the failure.
        error: &'event RenewError,
    },
    /// The configuration was reloaded; the tenants connect again.
    ConfigReloaded {
        /// Number of tenants.
        tenants: usize,
        /// Number of managed certificates.
        certificates: usize,
        /// Address of the standalone HTTP-01 server, if one runs.
        http01: Option<SocketAddr>,
        /// Address of the standalone TLS-ALPN-01 listener, if one runs.
        tls_alpn01: Option<SocketAddr>,
    },
    /// Reloading failed; the old configuration stays in use.
    ConfigReloadFailed {
        /// Cause of the failure.
        error: &'event CliError,
    },
    /// A shutdown signal arrived; waiting for the challenge cleanup.
    Stopping,
    /// The challenge cleanup did not finish in time.
    CleanupTimedOut {
        /// The timeout that elapsed.
        timeout: Duration,
    },
    /// A second shutdown signal arrived, so the challenge cleanup is left unfinished.
    CleanupSkipped,
}
