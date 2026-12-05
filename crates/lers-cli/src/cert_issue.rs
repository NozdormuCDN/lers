use std::io::Write;

use clap::Args;
use lers_core::{AriUsage, IssueEvent, IssueRequest, Issuer, RenewalPolicy};
use lers_crypto::KeyAlgorithm;
use lers_proto::SubjectId;
use lers_storage::{CertName, CertStore};
use time::OffsetDateTime;

use crate::account_args::{self, AccountArgs};
use crate::challenge_args::ChallengeArgs;
use crate::challenge_setup::ChallengeSetup;
use crate::cli_error::CliError;
use crate::key_type::KeyType;
#[cfg(feature = "mtc")]
use crate::mtc_report;
use crate::renewal_log;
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
    #[command(flatten)]
    challenge: ChallengeArgs,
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
        self.challenge.check_options()?;
        self.challenge.check_subjects(&self.domains)?;
        let (first, others) = self.domains.split_first().ok_or(CliError::NoSubjects)?;
        let name = CertName::from_subject(first);
        let (store, _lock) = self.storage.lock().await?;
        if !self.force && store.load_certificate(&name).await?.is_some() {
            return Err(CliError::CertificateExists { name });
        }
        let account = self.account.load(&store).await?;
        let method = self.challenge.method(&self.trust.provider_options()?)?;
        tracing::info!(certificate = %name, "issuing with {method}");

        let (mut challenge, solvers) = ChallengeSetup::new(method);
        challenge.start().await?;
        let issue = async {
            let (_, client) =
                account_args::connect_stored(&store, &self.account.account, account, &self.trust)
                    .await?;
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
                    renewal_log::log_issue_event(event);
                })
                .await
                .map_err(|source| CliError::Issue {
                    name: name.clone(),
                    source: Box::new(source),
                })
        };
        let bundle = challenge
            .run(Box::pin(issue))
            .await?
            .into_bundle(name.clone())?;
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
            &report::decision(&decision),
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
        #[cfg(feature = "mtc")]
        mtc_report::bundle(out, &bundle, &store.credentials_path(&name))?;
        Ok(())
    }
}
