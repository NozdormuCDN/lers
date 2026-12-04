use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use lers_core::{AriUsage, RenewalPolicy};
use lers_storage::{CertMetadata, CertName, CertStore, CertificateBundle, FsStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use time::OffsetDateTime;

use crate::account_args::AccountArgs;
use crate::cert_issue::IssueArgs;
use crate::cert_renew::RenewArgs;
use crate::cli_error::CliError;
use crate::remote_address::RemoteAddress;
use crate::remote_certificate;
use crate::report;
use crate::revoke_reason::RevokeReason;
use crate::storage_args::StorageArgs;
use crate::trust_args::TrustArgs;

/// Certificate subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum CertCommand {
    /// Request a new certificate and save it to the storage directory
    Issue(IssueArgs),
    /// Renew the stored certificates that are due
    ///
    /// A certificate is due at a random time inside the CA's ARI suggested window (RFC 9773) when
    /// the CA offers one, and otherwise when its remaining days run low. After a failed attempt,
    /// the next one waits 5 minutes, doubling up to 6 hours, or as long as the CA asks; `--force`
    /// renews anyway. Run it regularly, for example daily from cron or a systemd timer.
    Renew(RenewArgs),
    /// Revoke a certificate
    Revoke(RevokeArgs),
    /// Show certificate metadata and renewal decisions, from storage, a file or a TLS server
    Inspect(InspectArgs),
}

/// `lers cert revoke`.
#[derive(Debug, Args)]
pub(crate) struct RevokeArgs {
    /// Name of the certificate to revoke
    #[arg(long, short = 'n', value_name = "NAME")]
    name: CertName,
    /// Revocation reason
    #[arg(long, value_enum, default_value_t = RevokeReason::Unspecified)]
    reason: RevokeReason,
    /// Confirm the revocation
    #[arg(long)]
    yes: bool,
    #[command(flatten)]
    account: AccountArgs,
    #[command(flatten)]
    storage: StorageArgs,
    #[command(flatten)]
    trust: TrustArgs,
}

/// `lers cert inspect`.
#[derive(Debug, Args)]
pub(crate) struct InspectArgs {
    /// Certificate name; omit to list every certificate in the storage directory
    #[arg(long, short = 'n', value_name = "NAME", conflicts_with_all = ["file", "remote"])]
    name: Option<CertName>,
    /// Read a PEM certificate chain file directly instead of the storage directory
    #[arg(long, value_name = "FILE", conflicts_with = "remote")]
    file: Option<PathBuf>,
    /// Connect to this TLS server and show the certificate it presents (port 443 by default;
    /// write an IPv6 address with a port as `[2001:db8::1]:8443`)
    ///
    /// The chain is shown even when it is not trusted, together with the reason.
    #[arg(long, value_name = "HOST[:PORT]")]
    remote: Option<RemoteAddress>,
    /// With `--remote`, trust only the root certificates in this PEM file instead of the system
    /// trust store
    #[arg(long, value_name = "FILE", requires = "remote")]
    ca_bundle: Option<PathBuf>,
    #[command(flatten)]
    storage: StorageArgs,
}

impl CertCommand {
    /// Runs the subcommand.
    pub(crate) async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        match self {
            Self::Issue(args) => args.run(out).await,
            Self::Renew(args) => args.run(out).await,
            Self::Revoke(args) => args.run(out).await,
            Self::Inspect(args) => args.run(out).await,
        }
    }
}

impl RevokeArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        if !self.yes {
            return Err(CliError::ConfirmationRequired {
                action: "revoking the certificate",
            });
        }
        let store = self.storage.store();
        let bundle = load_bundle(&store, &self.name).await?;
        let path = store.certificate_path(&self.name);
        let leaf = first_certificate(bundle.chain_pem().as_bytes(), &path)?;
        let client = self.account.connect(&store, &self.trust).await?;
        let reason = self.reason.into();
        client.revoke(leaf.as_ref(), Some(reason)).await?;
        writeln!(
            out,
            "Certificate `{}` revoked (reason: {})",
            self.name,
            reason.name()
        )?;
        Ok(())
    }
}

impl InspectArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        let now = OffsetDateTime::now_utc();
        let policy = RenewalPolicy {
            ari: AriUsage::Ignore,
            ..RenewalPolicy::default()
        };
        if let Some(address) = &self.remote {
            let trust = TrustArgs::new(self.ca_bundle.clone());
            let chain =
                remote_certificate::fetch_chain(address, trust.anchors()?.verifier()?).await?;
            let metadata = CertMetadata::from_leaf_der(chain.leaf.as_ref())?;
            let decision = policy.decide(&metadata, None, now, 0);
            report::certificate(
                out,
                &address.to_string(),
                &metadata,
                &report::decision(&decision),
                now,
            )?;
            let count = chain.intermediates.len() + 1;
            writeln!(
                out,
                "  Chain          {count} {}",
                if count == 1 {
                    "certificate"
                } else {
                    "certificates"
                }
            )?;
            match &chain.distrust {
                None => writeln!(out, "  Trusted        yes ({})", trust.describe())?,
                Some(reason) => writeln!(out, "  Trusted        no: {reason}")?,
            }
            return Ok(());
        }
        if let Some(path) = &self.file {
            let bytes = fs::read(path).map_err(|source| CliError::ReadFile {
                path: path.clone(),
                source,
            })?;
            let leaf = first_certificate(&bytes, path)?;
            let metadata = CertMetadata::from_leaf_der(leaf.as_ref())?;
            let decision = policy.decide(&metadata, None, now, 0);
            report::certificate(
                out,
                &path.display().to_string(),
                &metadata,
                &report::decision(&decision),
                now,
            )?;
            return Ok(());
        }
        let store = self.storage.store();
        let names = selected_names(&store, self.name).await?;
        if names.is_empty() {
            writeln!(
                out,
                "No certificates in storage directory {}",
                store.root().display()
            )?;
        }
        for name in &names {
            let bundle = load_bundle(&store, name).await?;
            let decision = policy.decide(bundle.metadata(), None, now, 0);
            report::certificate(
                out,
                name.as_str(),
                bundle.metadata(),
                &report::decision(&decision),
                now,
            )?;
        }
        Ok(())
    }
}

/// Returns `name`, or every certificate in the store without one.
pub(crate) async fn selected_names(
    store: &FsStore,
    name: Option<CertName>,
) -> Result<Vec<CertName>, CliError> {
    match name {
        Some(name) => Ok(vec![name]),
        None => Ok(store.list_certificates().await?),
    }
}

/// Loads a stored certificate.
pub(crate) async fn load_bundle(
    store: &FsStore,
    name: &CertName,
) -> Result<CertificateBundle, CliError> {
    store
        .load_certificate(name)
        .await?
        .ok_or_else(|| CliError::CertificateNotFound { name: name.clone() })
}

/// Extracts the first (leaf) certificate from a PEM certificate chain.
fn first_certificate(pem: &[u8], path: &Path) -> Result<CertificateDer<'static>, CliError> {
    match CertificateDer::pem_slice_iter(pem).next() {
        Some(Ok(leaf)) => Ok(leaf),
        Some(Err(error)) => Err(CliError::InvalidPem {
            path: path.to_owned(),
            message: error.to_string(),
        }),
        None => Err(CliError::NoCertificate {
            path: path.to_owned(),
        }),
    }
}
