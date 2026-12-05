use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{ArgGroup, Args, Subcommand};
use lers_core::{AcmeClient, CoreError, RenewalPolicy, ReqwestTransport, RetryPolicy};
use lers_proto::RenewalInfo;
use lers_storage::{
    CertMetadata, CertName, CertStore, CertificateBundle, FsStore, RenewalStateStore,
};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use time::OffsetDateTime;

use crate::account_args::AccountArgs;
use crate::ca_directory::CaDirectory;
use crate::cert_issue::IssueArgs;
use crate::cert_renew::RenewArgs;
use crate::cli_error::CliError;
#[cfg(feature = "mtc")]
use crate::mtc_report;
use crate::proxy_args::ProxyArgs;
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
    #[cfg_attr(feature = "mtc", doc = "")]
    #[cfg_attr(
        feature = "mtc",
        doc = "For the certificates that are not renewed, the optional alternate chains that are \
               due, such as the landmark-relative form of a Merkle Tree Certificate, are \
               downloaded and saved with the certificate, except in a dry run. A chain that the \
               CA does not have ready yet is due again when the CA's `Retry-After` says, kept \
               between one minute and one day, or after 15 minutes without it."
    )]
    Renew(RenewArgs),
    /// Revoke a certificate
    Revoke(RevokeArgs),
    /// Show certificate metadata and renewal decisions, from storage, a file or a TLS server
    ///
    /// For a stored certificate, the renewal state that `lers cert renew` and `lers daemon` save
    /// is shown too: the CA's ARI suggested window (RFC 9773), when it is fetched again and the
    /// last failed renewal. The renewal decision follows the saved window and the delay that
    /// failures put on the next attempt, as theirs does with the default options. With
    /// `--server`, the window for the certificate of `--file` or `--remote` is fetched from the
    /// CA, and the renewal decision follows it.
    #[cfg_attr(feature = "mtc", doc = "")]
    #[cfg_attr(
        feature = "mtc",
        doc = "Merkle Tree Certificates are described too: their CA, their entry in the CA's \
               issuance log and the subtree that their proof covers, and, from storage, their \
               trust anchor IDs, their optional alternate chains, such as the landmark-relative \
               certificate, and the PEM credential list of all their certification paths."
    )]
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
#[command(group = ArgGroup::new("single").args(["file", "remote"]))]
#[command(group = ArgGroup::new("network").args(["remote", "server"]).multiple(true))]
#[command(group = ArgGroup::new("proxied").args(["proxy"]).requires("server"))]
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
    /// The chain is shown even when it is not trusted, together with the reason. The connection
    /// is direct, even with `--proxy`.
    #[arg(long, value_name = "HOST[:PORT]")]
    remote: Option<RemoteAddress>,
    /// With `--file` or `--remote`, fetch the certificate's ARI suggested window (RFC 9773) from
    /// this ACME directory: `letsencrypt`, `letsencrypt-staging`, `pebble` or an https URL
    ///
    /// The renewal decision then follows the window. ARI needs no account.
    #[arg(long, short = 's', value_name = "DIRECTORY", requires = "single")]
    server: Option<CaDirectory>,
    /// Trust only the root certificates in this PEM file instead of the system trust store, when
    /// connecting to the TLS server of `--remote` and the ACME server of `--server`
    #[arg(long, value_name = "FILE", requires = "network")]
    ca_bundle: Option<PathBuf>,
    #[command(flatten)]
    proxy: ProxyArgs,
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
        let (store, _lock) = self.storage.lock().await?;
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
        let trust = TrustArgs::new(self.ca_bundle.clone(), self.proxy.clone());
        if let Some(address) = &self.remote {
            let chain =
                remote_certificate::fetch_chain(address, trust.anchors()?.verifier()?).await?;
            self.leaf(out, &address.to_string(), chain.leaf.as_ref(), &trust, now)
                .await?;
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
            return self
                .leaf(out, &path.display().to_string(), leaf.as_ref(), &trust, now)
                .await;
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
        // The default policy of `lers cert renew`.
        let policy = RenewalPolicy::default();
        for name in &names {
            let bundle = load_bundle(&store, name).await?;
            let metadata = bundle.metadata();
            let state = store.load_renewal_state(name).await;
            let saved = match &state {
                // A state saved for an earlier certificate does not apply to this one.
                Ok(Some(state))
                    if state.serial_hex.as_deref() == Some(metadata.serial_hex.as_str()) =>
                {
                    Some(state)
                }
                _ => None,
            };
            let window = saved.and_then(|state| state.renewal_info.as_ref());
            let entropy = saved.map_or(0, |state| state.entropy);
            let decision = policy.decide(metadata, window, now, entropy);
            let renewal = report::stored_decision(&decision, saved, now);
            report::certificate(out, name.as_str(), metadata, &renewal, now)?;
            match &state {
                Ok(_) => report::renewal_state(out, saved)?,
                Err(error) => writeln!(
                    out,
                    "  Renewal state  unreadable: {}",
                    report::error_chain(error)
                )?,
            }
            #[cfg(feature = "mtc")]
            mtc_report::bundle(out, &bundle, &store.credentials_path(name))?;
        }
        Ok(())
    }

    /// Writes the metadata of the certificate of `--file` or `--remote`, given as the DER leaf
    /// certificate, and when it is renewed, following its ARI window when `--server` is given.
    /// Failing to fetch the window is reported in the output, not as an error, like an untrusted
    /// chain; an unusable `--ca-bundle` is an error.
    async fn leaf(
        &self,
        out: &mut impl Write,
        label: &str,
        der: &[u8],
        trust: &TrustArgs,
        now: OffsetDateTime,
    ) -> Result<(), CliError> {
        let metadata = CertMetadata::from_leaf_der(der)?;
        let renewal_info = match &self.server {
            Some(server) => Some(fetch_renewal_info(server, &metadata, trust.transport()?).await),
            None => None,
        };
        let policy = RenewalPolicy::default();
        let window = renewal_info
            .as_ref()
            .and_then(|fetched| fetched.as_ref().ok());
        // Without randomness, the decision names the start of the window.
        let decision = policy.decide(&metadata, window, now, 0);
        report::certificate(out, label, &metadata, &report::decision(&decision), now)?;
        match renewal_info {
            None => {}
            Some(Ok(info)) => report::renewal_info(out, &info)?,
            Some(Err(reason)) => writeln!(out, "  ARI window     unavailable: {reason}")?,
        }
        #[cfg(feature = "mtc")]
        mtc_report::leaf(out, der)?;
        Ok(())
    }
}

/// Fetches a certificate's ARI window from the CA; on failure, returns the reason.
async fn fetch_renewal_info(
    server: &CaDirectory,
    metadata: &CertMetadata,
    transport: ReqwestTransport,
) -> Result<RenewalInfo, String> {
    let Some(cert_id) = &metadata.ari_cert_id else {
        return Err("the certificate has no authority key identifier".to_owned());
    };
    let fetched = async {
        let client = AcmeClient::connect(transport, server.url(), RetryPolicy::default()).await?;
        Ok::<_, CoreError>(client.fetch_renewal_info(cert_id).await?.renewal_info)
    };
    fetched
        .await
        .map_err(|error| report::error_chain(&error).trim_end().to_owned())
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
