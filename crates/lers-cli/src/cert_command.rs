use std::fs;
use std::io::Write;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use lers_core::{AriUsage, RenewalDecision, RenewalPolicy};
use lers_crypto::KeyAlgorithm;
use lers_dns::ProviderRegistry;
use lers_proto::SubjectId;
use lers_storage::{CertMetadata, CertName, CertStore, CertificateBundle, FsStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::account_args::AccountArgs;
use crate::challenge_kind::ChallengeKind;
use crate::cli_error::CliError;
use crate::key_type::KeyType;
use crate::lers_config::ConfigIssue;
use crate::report;
use crate::revoke_reason::RevokeReason;
use crate::storage_args::StorageArgs;
use crate::trust_args::TrustArgs;

/// Certificate subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum CertCommand {
    /// Request a new certificate
    Issue(IssueArgs),
    /// Check whether certificates need renewal, by remaining days or the CA's ARI suggested window
    Renew(RenewArgs),
    /// Revoke a certificate
    Revoke(RevokeArgs),
    /// Show certificate metadata and renewal decisions offline
    Inspect(InspectArgs),
}

/// `lers cert issue`.
#[derive(Debug, Args)]
pub(crate) struct IssueArgs {
    /// Domain name, wildcard or IP address to include; may be repeated
    ///
    /// The first value determines the certificate name.
    #[arg(short = 'd', long = "domain", value_name = "DOMAIN", required = true)]
    domains: Vec<SubjectId>,
    /// Challenge type
    #[arg(long, value_enum, default_value_t = ChallengeKind::Http01)]
    challenge: ChallengeKind,
    /// DNS provider kind for dns-01; see `lers dns list`
    #[arg(long, value_name = "KIND", required_if_eq("challenge", "dns"))]
    dns_provider: Option<String>,
    /// DNS provider configuration file (TOML)
    ///
    /// The whole file is the provider's configuration table.
    #[arg(long, value_name = "FILE", requires = "dns_provider")]
    dns_config: Option<PathBuf>,
    /// Certificate private key algorithm
    #[arg(long, value_enum, value_name = "ALGORITHM", default_value_t = KeyType::CERTIFICATE_DEFAULT)]
    key_type: KeyType,
    /// ACME profile; the CA must advertise it in its directory
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,
    #[command(flatten)]
    account: AccountArgs,
    #[command(flatten)]
    storage: StorageArgs,
    #[command(flatten)]
    trust: TrustArgs,
}

/// `lers cert renew`.
#[derive(Debug, Args)]
pub(crate) struct RenewArgs {
    /// Check only this certificate; omit to check every certificate in the storage directory
    #[arg(long, short = 'n', value_name = "NAME")]
    name: Option<CertName>,
    /// Renew when fewer than this many days remain (default: a third of the total lifetime)
    #[arg(long, value_name = "DAYS", conflicts_with = "ari")]
    days: Option<NonZeroU16>,
    /// Query the CA's ARI suggested window (RFC 9773); requires a registered account
    #[arg(long)]
    ari: bool,
    #[command(flatten)]
    account: AccountArgs,
    #[command(flatten)]
    storage: StorageArgs,
    #[command(flatten)]
    trust: TrustArgs,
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
    #[arg(long, short = 'n', value_name = "NAME", conflicts_with = "file")]
    name: Option<CertName>,
    /// Read a PEM certificate chain file directly instead of the storage directory
    #[arg(long, value_name = "FILE")]
    file: Option<PathBuf>,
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

impl IssueArgs {
    /// Validates the arguments and prints the issuance plan; the full issuance flow is not
    /// implemented yet.
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        self.challenge.check_subjects(&self.domains)?;
        self.challenge
            .check_dns_provider(self.dns_provider.is_some())?;
        let provider = match &self.dns_provider {
            Some(kind) => {
                let config = match &self.dns_config {
                    Some(path) => read_provider_config(path)?,
                    None => toml::Table::new(),
                };
                let provider = ProviderRegistry::with_builtin_providers()
                    .build(kind, &config)
                    .map_err(|source| CliError::DnsProvider {
                        name: kind.clone(),
                        source,
                    })?;
                Some(provider)
            }
            None => None,
        };
        let store = self.storage.store();
        let account = self.account.load(&store).await?;
        let name = self.domains.first().map_or_else(
            || "-".to_owned(),
            |first| CertName::from_subject(first).to_string(),
        );
        let provider = provider
            .map(|provider| format!(" (DNS provider {})", provider.name()))
            .unwrap_or_default();
        writeln!(out, "Issuance plan")?;
        writeln!(out, "  Certificate name  {name}")?;
        writeln!(out, "  Subjects          {}", report::join(&self.domains))?;
        writeln!(
            out,
            "  Challenge type    {}{provider}",
            self.challenge.challenge_type()
        )?;
        writeln!(
            out,
            "  Key algorithm     {}",
            KeyAlgorithm::from(self.key_type)
        )?;
        writeln!(
            out,
            "  Profile           {}",
            self.profile.as_deref().unwrap_or("-")
        )?;
        writeln!(
            out,
            "  Account           {} ({})",
            self.account.account, account.directory
        )?;
        writeln!(out, "  Trust anchors     {}", self.trust.describe())?;
        Err(CliError::NotYetImplemented {
            feature: "the full issuance flow",
        })
    }
}

impl RenewArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        let store = self.storage.store();
        let names = selected_names(&store, self.name).await?;
        let policy = RenewalPolicy {
            renew_before: self
                .days
                .map(|days| time::Duration::days(i64::from(days.get()))),
            ari: if self.ari {
                AriUsage::Prefer
            } else {
                AriUsage::Ignore
            },
            ..RenewalPolicy::default()
        };
        let client = if self.ari {
            Some(self.account.connect(&store, &self.trust).await?)
        } else {
            None
        };
        let now = OffsetDateTime::now_utc();
        let mut due = 0_usize;
        for name in &names {
            let bundle = load_bundle(&store, name).await?;
            let metadata = bundle.metadata();
            let renewal_info = match (&client, &metadata.ari_cert_id) {
                (Some(client), Some(cert_id)) => {
                    Some(client.fetch_renewal_info(cert_id).await?.renewal_info)
                }
                _ => None,
            };
            let entropy = lers_crypto::secure_random_u64()?;
            let decision = policy.decide(metadata, renewal_info.as_ref(), now, entropy);
            if matches!(decision, RenewalDecision::RenewNow { .. }) {
                due += 1;
            }
            writeln!(out, "{name}  {}", report::decision(&decision))?;
        }
        if names.is_empty() {
            writeln!(
                out,
                "No certificates in storage directory {}",
                store.root().display()
            )?;
        }
        if due > 0 {
            return Err(CliError::NotYetImplemented {
                feature: "renewal issuance",
            });
        }
        Ok(())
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
        if let Some(path) = &self.file {
            let bytes = fs::read(path).map_err(|source| CliError::ReadFile {
                path: path.clone(),
                source,
            })?;
            let leaf = first_certificate(&bytes, path)?;
            let metadata = CertMetadata::from_leaf_der(leaf.as_ref())?;
            let decision = policy.decide(&metadata, None, now, 0);
            report::certificate(out, &path.display().to_string(), &metadata, &decision, now)?;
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
            report::certificate(out, name.as_str(), bundle.metadata(), &decision, now)?;
        }
        Ok(())
    }
}

async fn selected_names(
    store: &FsStore,
    name: Option<CertName>,
) -> Result<Vec<CertName>, CliError> {
    match name {
        Some(name) => Ok(vec![name]),
        None => Ok(store.list_certificates().await?),
    }
}

async fn load_bundle(store: &FsStore, name: &CertName) -> Result<CertificateBundle, CliError> {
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

/// Reads a DNS provider configuration file. The content may contain credentials, so the buffer is
/// zeroized on drop.
fn read_provider_config(path: &Path) -> Result<toml::Table, CliError> {
    let text = Zeroizing::new(
        fs::read_to_string(path).map_err(|source| CliError::ReadFile {
            path: path.to_owned(),
            source,
        })?,
    );
    toml::from_str(&text).map_err(|error| ConfigIssue::syntax(&text, &error).at(path))
}
