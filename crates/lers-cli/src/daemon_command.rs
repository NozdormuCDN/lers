use std::error::Error;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use clap::Args;
use tracing::field;

use crate::cli_error::CliError;
use crate::daemon::{self, Daemon};
use crate::daemon_event::DaemonEvent;
use crate::daemon_signals::DaemonSignals;
use crate::renewal_log;
use crate::report;

/// `lers daemon`.
#[derive(Debug, Args)]
pub(crate) struct DaemonArgs {
    /// Configuration file
    #[arg(
        short = 'c',
        long = "config",
        value_name = "FILE",
        default_value = "/etc/lers/lers.toml"
    )]
    config: PathBuf,
    /// Validate the configuration, print a summary and exit
    ///
    /// Checks the syntax, the cross-references, the DNS provider settings and the files that the
    /// configuration names: CA bundles, webroots and deploy hook programs. Does not access the
    /// network or start the daemon.
    #[arg(long)]
    check: bool,
}

impl DaemonArgs {
    /// Runs the subcommand.
    pub(crate) async fn run(&self, out: &mut impl Write) -> Result<(), CliError> {
        let loaded = daemon::load_config(&self.config)?;
        if self.check {
            let (config, dns) = (&loaded.config, &loaded.dns);
            config.describe(out)?;
            writeln!(
                out,
                "Configuration is valid (tenants: {}, certificates: {}, \
                 DNS provider instances: {}, deploy hooks: {})",
                config.tenants.len(),
                config.certificate_names().count(),
                dns.providers.len(),
                config.deploy_hooks.len()
            )?;
            return Ok(());
        }
        warn_if_readable_by_others(&self.config);
        let mut signals = DaemonSignals::install().map_err(CliError::Signal)?;
        Daemon::start(self.config.clone(), loaded)
            .await?
            .run(&mut signals, log_event)
            .await;
        Ok(())
    }
}

/// The configuration file may contain credentials: warn to tighten its permissions when the group
/// or other users can access it.
fn warn_if_readable_by_others(path: &Path) {
    if let Ok(metadata) = fs::metadata(path)
        && metadata.permissions().mode() & 0o077 != 0
    {
        tracing::warn!(
            path = %path.display(),
            mode = format_args!("{:o}", metadata.permissions().mode() & 0o777),
            "configuration file is readable by other users and its credentials may leak; \
             consider chmod 600"
        );
    }
}

async fn log_event(event: &DaemonEvent<'_>) {
    match event {
        DaemonEvent::Started {
            tenants,
            certificates,
            http01,
            tls_alpn01,
        } => tracing::info!(
            tenants = *tenants,
            certificates = *certificates,
            http01 = http01.map(field::display),
            tls_alpn01 = tls_alpn01.map(field::display),
            "daemon started"
        ),
        DaemonEvent::StorageBusy
        | DaemonEvent::StorageLockFailed { .. }
        | DaemonEvent::AccountChanged { .. }
        | DaemonEvent::AccountUnreadable { .. }
        | DaemonEvent::AccountRestored { .. }
        | DaemonEvent::AccountRegistered { .. }
        | DaemonEvent::ContactUpdated { .. }
        | DaemonEvent::ContactNotUpdated { .. }
        | DaemonEvent::TenantFailed { .. } => log_account_event(event),
        DaemonEvent::Renewal(event) => renewal_log::log_renewal_event(event),
        DaemonEvent::RenewalScheduled { at, reason } => tracing::info!(
            at = %report::rfc3339(*at),
            reason = report::reason(*reason),
            "renewal scheduled"
        ),
        DaemonEvent::BackingOff { until } => tracing::warn!(
            until = %report::rfc3339(*until),
            "renewal is due, but earlier failures delay the next attempt"
        ),
        DaemonEvent::CheckFailed { error, retry_at } => tracing::error!(
            error = *error as &dyn Error,
            retry_at = %report::rfc3339(*retry_at),
            "renewal failed"
        ),
        DaemonEvent::DueAfterRenewal { next_check } => tracing::warn!(
            next_check = %report::rfc3339(*next_check),
            "the new certificate is due for renewal already; check the system clock and the \
             CA's ARI window"
        ),
        DaemonEvent::BackoffLifted => {
            tracing::info!("lifted the delay that earlier failures put on the next attempt");
        }
        DaemonEvent::BackoffNotLifted { error } => tracing::warn!(
            error = *error as &dyn Error,
            "cannot lift the delay that earlier failures put on the next attempt"
        ),
        DaemonEvent::ConfigReloaded {
            tenants,
            certificates,
            http01,
            tls_alpn01,
        } => tracing::info!(
            tenants = *tenants,
            certificates = *certificates,
            http01 = http01.map(field::display),
            tls_alpn01 = tls_alpn01.map(field::display),
            "configuration reloaded"
        ),
        DaemonEvent::ConfigReloadFailed { error } => tracing::error!(
            error = *error as &dyn Error,
            "failed to reload the configuration; keeping the old one"
        ),
        DaemonEvent::Stopping => {
            tracing::info!("shutdown signal received; waiting for the challenge cleanup");
        }
        DaemonEvent::CleanupTimedOut { timeout } => tracing::warn!(
            ?timeout,
            "the challenge cleanup timed out; some challenge records may remain"
        ),
        DaemonEvent::CleanupSkipped => {
            tracing::warn!("second shutdown signal received; some challenge records may remain");
        }
    }
}

/// Logs the events of a round before the certificate checks: the storage lock and the tenants'
/// accounts.
fn log_account_event(event: &DaemonEvent<'_>) {
    match event {
        DaemonEvent::StorageBusy => tracing::info!(
            "another lers process is changing the storage directory; waiting until it has finished"
        ),
        DaemonEvent::StorageLockFailed { error, retry_at } => tracing::error!(
            error = *error as &dyn Error,
            retry_at = %report::rfc3339(*retry_at),
            "cannot lock the storage directory; skipping this round"
        ),
        DaemonEvent::AccountChanged { tenant } => tracing::info!(
            %tenant,
            "the saved account changed, as after `lers account key-rollover`; connecting again"
        ),
        DaemonEvent::AccountUnreadable { tenant, error } => tracing::warn!(
            %tenant,
            error = *error as &dyn Error,
            "cannot read the saved account; keeping the connected one"
        ),
        DaemonEvent::AccountRestored { tenant, url } => {
            tracing::info!(%tenant, account = %url, "account restored");
        }
        DaemonEvent::AccountRegistered { tenant, url } => {
            tracing::info!(%tenant, account = %url, "account registered and saved");
        }
        DaemonEvent::ContactUpdated { tenant, contact } => tracing::info!(
            %tenant,
            contact = %report::join(contact.iter()),
            "updated the account's contact from the configuration"
        ),
        DaemonEvent::ContactNotUpdated { tenant, error } => tracing::warn!(
            %tenant,
            error = *error as &dyn Error,
            "cannot update the account's contact; trying again when the account connects again, \
             as after a reload (SIGHUP)"
        ),
        DaemonEvent::TenantFailed {
            tenant,
            error,
            retry_at,
        } => tracing::error!(
            %tenant,
            error = *error as &dyn Error,
            retry_at = %report::rfc3339(*retry_at),
            "cannot connect the account; its certificates wait"
        ),
        _ => tracing::debug!(?event, "daemon event"),
    }
}
