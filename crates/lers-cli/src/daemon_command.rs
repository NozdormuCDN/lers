use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use clap::Args;
use lers_dns::ProviderRegistry;

use crate::cli_error::CliError;
use crate::daemon::Daemon;
use crate::daemon_event::DaemonEvent;
use crate::daemon_signals::DaemonSignals;
use crate::lers_config::LersConfig;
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
    /// Checks the syntax, cross-references and DNS provider settings. Does not access the network
    /// or start the daemon.
    #[arg(long)]
    check: bool,
}

impl DaemonArgs {
    /// Runs the subcommand.
    pub(crate) async fn run(&self, out: &mut impl Write) -> Result<(), CliError> {
        let config = LersConfig::load(&self.config)?;
        let providers = config.build_dns_providers(&ProviderRegistry::with_builtin_providers())?;
        if self.check {
            config.describe(out)?;
            writeln!(
                out,
                "Configuration is valid (tenants: {}, certificates: {}, \
                 DNS provider instances: {})",
                config.tenants.len(),
                config.certificate_names().count(),
                providers.len()
            )?;
            return Ok(());
        }
        warn_if_readable_by_others(&self.config);
        let mut signals = DaemonSignals::install().map_err(CliError::Signal)?;
        Daemon::start(self.config.clone(), config)
            .run(&mut signals, async |event: &DaemonEvent<'_>| {
                log_event(event);
            })
            .await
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

fn log_event(event: &DaemonEvent<'_>) {
    match event {
        DaemonEvent::Started { certificates } => {
            tracing::info!(certificates = *certificates, "daemon started");
        }
        DaemonEvent::CertificatePublished { name, metadata } => tracing::info!(
            certificate = %name,
            serial = %metadata.serial_hex,
            not_after = %report::rfc3339(metadata.not_after),
            "certificate published to the hot-reload channel"
        ),
        DaemonEvent::CertificateMissing { name } => tracing::warn!(
            certificate = %name,
            "certificate not found in storage; automatic initial issuance is not implemented yet"
        ),
        DaemonEvent::PublishFailed { name, error } => {
            tracing::error!(certificate = %name, error = %error, "failed to publish certificate");
        }
        DaemonEvent::StorageFailed { name, error } => {
            tracing::error!(certificate = %name, error = %error, "failed to read certificate");
        }
        DaemonEvent::RenewalScheduled { name, at, reason } => tracing::info!(
            certificate = %name,
            at = %report::rfc3339(*at),
            reason = report::reason(*reason),
            "renewal scheduled"
        ),
        DaemonEvent::RenewalDue { name, reason } => tracing::warn!(
            certificate = %name,
            reason = report::reason(*reason),
            "certificate is due for renewal; automatic renewal issuance is not implemented yet"
        ),
        DaemonEvent::ConfigReloaded { certificates } => {
            tracing::info!(certificates = *certificates, "configuration reloaded");
        }
        DaemonEvent::ConfigReloadFailed { error } => {
            tracing::error!(error = %error, "failed to reload configuration; keeping the old one");
        }
        DaemonEvent::Stopping => tracing::info!("shutdown signal received; awaiting cleanup tasks"),
        DaemonEvent::CleanupTimedOut { timeout } => {
            tracing::warn!(
                ?timeout,
                "cleanup tasks timed out; some challenge records may remain"
            );
        }
    }
}
