use std::fs;
use std::future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::Args;
use lers_core::{AriUsage, IssueEvent, IssueRequest, Issuer, RenewalPolicy};
use lers_crypto::KeyAlgorithm;
use lers_dns::{DynDnsProvider, ProviderRegistry};
use lers_proto::{ChallengeType, SubjectId};
use lers_storage::{CertName, CertStore};
use time::OffsetDateTime;
use tokio::signal::unix::{self, SignalKind};
use zeroize::Zeroizing;

use crate::account_args::{self, AccountArgs};
use crate::challenge_kind::{ChallengeKind, ChallengeMismatch};
use crate::challenge_setup::{
    ChallengeMethod, ChallengeSetup, DEFAULT_ALPN_LISTEN, DEFAULT_HTTP_LISTEN,
};
use crate::cli_error::CliError;
use crate::key_type::KeyType;
use crate::lers_config::ConfigIssue;
use crate::report;
use crate::storage_args::StorageArgs;
use crate::trust_args::TrustArgs;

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
    /// For http-01, the address of the built-in HTTP server (default: port 80 on every address)
    ///
    /// The default, `[::]:80`, listens on IPv6 and, where the system allows dual-stack sockets, on
    /// IPv4 too.
    #[arg(long, value_name = "ADDRESS", conflicts_with = "webroot")]
    http_listen: Option<SocketAddr>,
    /// For http-01, write the challenge files under this document root of a running web server
    /// instead of listening
    ///
    /// The web server must serve `<DIR>/.well-known/acme-challenge/` at
    /// `http://<DOMAIN>/.well-known/acme-challenge/`.
    #[arg(long, value_name = "DIR")]
    webroot: Option<PathBuf>,
    /// For tls-alpn-01, the address of the built-in TLS listener (default: port 443 on every
    /// address)
    ///
    /// The default, `[::]:443`, listens on IPv6 and, where the system allows dual-stack sockets,
    /// on IPv4 too.
    #[arg(long, value_name = "ADDRESS")]
    alpn_listen: Option<SocketAddr>,
    /// For dns-01, the DNS provider kind; see `lers dns list`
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
    /// Prefer the alternate chain whose topmost certificate is issued by this common name
    ///
    /// The CA's default chain is kept when none of its chains matches.
    #[arg(long, value_name = "ISSUER")]
    preferred_chain: Option<String>,
    /// Issue even if a certificate with this name is stored, replacing it
    #[arg(long)]
    force: bool,
    #[command(flatten)]
    account: AccountArgs,
    #[command(flatten)]
    storage: StorageArgs,
    #[command(flatten)]
    trust: TrustArgs,
}

impl IssueArgs {
    /// Issues the certificate, saves it to the storage directory and prints a summary.
    pub(crate) async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        self.check_challenge()?;
        let (first, others) = self.domains.split_first().ok_or(CliError::NoSubjects)?;
        let name = CertName::from_subject(first);
        let store = self.storage.store();
        if !self.force && store.load_certificate(&name).await?.is_some() {
            return Err(CliError::CertificateExists { name });
        }
        let account = self.account.load(&store).await?;
        let method = self.challenge_method()?;
        tracing::info!(certificate = %name, "issuing with {method}");

        let (challenge, solvers) = ChallengeSetup::start(method).await?;
        let issue = async {
            let client = account_args::connect_stored(&account, &self.trust).await?;
            let mut request = IssueRequest::new(first.clone())
                .subjects(others.iter().cloned())
                .key_algorithm(self.key_type.into());
            if let Some(profile) = &self.profile {
                request = request.profile(profile.clone());
            }
            if let Some(issuer) = &self.preferred_chain {
                request = request.preferred_chain(issuer.clone());
            }
            Issuer::new(client, solvers)
                .issue_with_events(request, async |event: &IssueEvent<'_>| {
                    log_issue_event(event);
                })
                .await
                .map_err(|source| CliError::Issue {
                    name: name.clone(),
                    source: Box::new(source),
                })
        };
        // Dropping an unfinished issuance hands the challenges set up so far to the reaper,
        // which the shutdown below waits for.
        let issued = tokio::select! {
            issued = issue => issued,
            () = interrupted() => {
                tracing::warn!("interrupted; cleaning up the challenges");
                Err(CliError::Interrupted)
            }
        };
        tokio::select! {
            () = challenge.shutdown() => {}
            () = interrupted() => {
                tracing::warn!("interrupted again; leaving the challenges as they are");
            }
        }
        let bundle = issued?.into_bundle(name.clone())?;
        store.save_certificate(&bundle).await?;

        let now = OffsetDateTime::now_utc();
        let policy = RenewalPolicy {
            ari: AriUsage::Ignore,
            ..RenewalPolicy::default()
        };
        let decision = policy.decide(bundle.metadata(), None, now, 0);
        report::certificate(
            out,
            &format!("Certificate `{name}` issued"),
            bundle.metadata(),
            &decision,
            now,
        )?;
        writeln!(
            out,
            "  Key algorithm  {}",
            KeyAlgorithm::from(self.key_type)
        )?;
        writeln!(
            out,
            "  Saved to       {}",
            store.certificate_path(&name).display()
        )?;
        Ok(())
    }

    /// Checks that the subjects and the challenge options fit the challenge type.
    fn check_challenge(&self) -> Result<(), ChallengeMismatch> {
        self.challenge.check_subjects(&self.domains)?;
        let options = [
            (
                "--http-listen",
                ChallengeKind::Http01,
                self.http_listen.is_some(),
            ),
            ("--webroot", ChallengeKind::Http01, self.webroot.is_some()),
            (
                "--alpn-listen",
                ChallengeKind::TlsAlpn01,
                self.alpn_listen.is_some(),
            ),
            (
                "--dns-provider",
                ChallengeKind::Dns01,
                self.dns_provider.is_some(),
            ),
        ];
        for (option, applies_to, given) in options {
            self.challenge.check_option(option, applies_to, given)?;
        }
        Ok(())
    }

    fn challenge_method(&self) -> Result<ChallengeMethod, CliError> {
        Ok(match self.challenge {
            ChallengeKind::Http01 => match &self.webroot {
                // Checked here rather than when the first challenge is written, which is after
                // the order was placed.
                Some(path) if !path.is_dir() => {
                    return Err(CliError::WebrootNotFound { path: path.clone() });
                }
                Some(path) => ChallengeMethod::Webroot(path.clone()),
                None => {
                    ChallengeMethod::HttpListen(self.http_listen.unwrap_or(DEFAULT_HTTP_LISTEN))
                }
            },
            ChallengeKind::TlsAlpn01 => {
                ChallengeMethod::AlpnListen(self.alpn_listen.unwrap_or(DEFAULT_ALPN_LISTEN))
            }
            ChallengeKind::Dns01 => {
                let kind =
                    self.dns_provider
                        .as_deref()
                        .ok_or(ChallengeMismatch::MissingOption {
                            option: "--dns-provider",
                            challenge: ChallengeType::Dns01,
                        })?;
                ChallengeMethod::Dns(dns_provider(kind, self.dns_config.as_deref())?)
            }
        })
    }
}

/// Builds a DNS provider from its configuration file, or from an empty configuration.
fn dns_provider(kind: &str, config: Option<&Path>) -> Result<DynDnsProvider, CliError> {
    let config = match config {
        Some(path) => read_provider_config(path)?,
        None => toml::Table::new(),
    };
    ProviderRegistry::with_builtin_providers()
        .build(kind, &config)
        .map_err(|source| CliError::DnsProvider {
            name: kind.to_owned(),
            source,
        })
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

/// Resolves when SIGINT, SIGTERM or SIGHUP arrives. A signal whose handler cannot be installed
/// keeps its default action.
async fn interrupted() {
    async fn wait(kind: SignalKind) {
        match unix::signal(kind) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::warn!(%error, "cannot handle a signal; it would skip the challenge cleanup");
                future::pending::<()>().await;
            }
        }
    }
    tokio::select! {
        () = wait(SignalKind::interrupt()) => {}
        () = wait(SignalKind::terminate()) => {}
        () = wait(SignalKind::hangup()) => {}
    }
}

/// Logs the progress of an issuance.
fn log_issue_event(event: &IssueEvent<'_>) {
    match event {
        IssueEvent::OrderCreated { url, .. } => tracing::info!(order = %url, "order created"),
        IssueEvent::AuthorizationReused { subject } => {
            tracing::info!(%subject, "authorization is still valid; no challenge needed");
        }
        IssueEvent::ChallengeStarted { subject, challenge } => {
            tracing::info!(%subject, %challenge, "setting up the challenge");
        }
        IssueEvent::ChallengeSubmitted { subject, challenge } => {
            tracing::info!(%subject, %challenge, "waiting for the CA to validate");
        }
        IssueEvent::AuthorizationValid { subject } => {
            tracing::info!(%subject, "authorization valid");
        }
        IssueEvent::AuthorizationDeactivated { subject } => {
            tracing::info!(%subject, "deactivated the pending authorization");
        }
        IssueEvent::Finalizing { url } => tracing::info!(order = %url, "finalizing the order"),
        IssueEvent::PreferredChainUnavailable { issuer } => tracing::warn!(
            %issuer,
            "the CA offers no chain from this issuer; keeping its default chain"
        ),
        IssueEvent::CertificateIssued { url } => {
            tracing::info!(certificate = %url, "certificate downloaded");
        }
        // `cert issue` never asks for `replaces`.
        IssueEvent::ReplacesOmitted { .. } => {}
        _ => tracing::debug!(?event, "issuance event"),
    }
}
