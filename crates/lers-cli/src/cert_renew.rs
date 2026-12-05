//! `lers cert renew`.

#[cfg(feature = "mtc")]
use std::cell::RefCell;
use std::error::Error;
#[cfg(feature = "mtc")]
use std::io;
use std::io::Write;
use std::num::NonZeroU16;

use clap::Args;
use lers_core::{
    AriUsage, BoxError, CertificateSpec, Issuer, ManagedCertificate, RenewError, RenewalEvent,
    RenewalPlan, RenewalPolicy, Renewer,
};
use lers_crypto::{KeyAlgorithm, PrivateKeyMaterial};
use lers_storage::{CertName, CertStore, CertificateBundle, FsStore};
use time::OffsetDateTime;
use tracing::{Instrument, Span};

use crate::account_args::AccountArgs;
use crate::cert_command;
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

/// `lers cert renew`.
#[derive(Debug, Args)]
pub(crate) struct RenewArgs {
    /// Renew only this certificate; omit to check every certificate in the storage directory
    #[arg(long, short = 'n', value_name = "NAME")]
    name: Option<CertName>,
    #[command(flatten)]
    challenge: ChallengeArgs,
    /// Private key algorithm of the new certificates (default: that of the current key)
    #[arg(long, value_enum, value_name = "ALGORITHM")]
    key_type: Option<KeyType>,
    /// ACME profile of the new certificates; the CA must advertise it in its directory
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,
    /// Prefer the alternate chain whose topmost certificate is issued by this common name
    ///
    /// The CA's default chain is kept when none of its chains matches.
    #[arg(long, value_name = "ISSUER")]
    preferred_chain: Option<String>,
    /// Without an ARI window from the CA, renew when fewer than this many days remain (default:
    /// a third of the total lifetime)
    ///
    /// For a certificate whose lifetime is not longer than this, a third of the lifetime applies
    /// instead, with a warning, so that the certificate is not renewed on every run.
    #[arg(long, value_name = "DAYS")]
    days: Option<NonZeroU16>,
    /// Ignore the CA's ARI suggested window (RFC 9773) and decide by the remaining days alone
    #[arg(long)]
    no_ari: bool,
    /// Renew now, even if a certificate is not due or earlier failures delay its next attempt
    #[arg(long, conflicts_with = "dry_run")]
    force: bool,
    /// Show which certificates are due without renewing any
    ///
    /// The CA's ARI windows are still fetched when they are due, and saved for the next run.
    #[arg(long)]
    dry_run: bool,
    #[command(flatten)]
    account: AccountArgs,
    #[command(flatten)]
    storage: StorageArgs,
    #[command(flatten)]
    trust: TrustArgs,
}

/// A stored certificate and what to request when renewing it.
struct Selected {
    name: CertName,
    spec: CertificateSpec,
    key_algorithm: KeyAlgorithm,
}

/// A certificate to renew now.
struct Due {
    certificate: ManagedCertificate,
    plan: RenewalPlan,
    key_algorithm: KeyAlgorithm,
    span: Span,
}

impl RenewArgs {
    /// Checks every selected certificate, renews the due ones and prints the results. A failure
    /// does not stop the other certificates; the failures are returned together at the end.
    pub(crate) async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        self.challenge.check_options()?;
        let (store, _lock) = self.storage.lock().await?;
        let renewer = Renewer::new(store, self.policy());
        let names = cert_command::selected_names(renewer.store(), self.name.clone()).await?;
        if names.is_empty() {
            writeln!(
                out,
                "No certificates in storage directory {}",
                renewer.store().root().display()
            )?;
            return Ok(());
        }
        let checked = names.len();
        let mut errors = Vec::new();
        let mut selected = Vec::new();
        for name in names {
            match self.select(renewer.store(), name).await {
                Ok(certificate) => selected.push(certificate),
                Err(error) => errors.push(error),
            }
        }
        if selected.is_empty() {
            return into_result(checked, errors.len(), errors);
        }

        let client = self.account.connect(renewer.store(), &self.trust).await?;
        let method = self.challenge.method(&self.trust.provider_options()?)?;
        let method_text = method.to_string();
        let (mut challenge, solvers) = ChallengeSetup::new(method);
        let mut due = Vec::new();
        for certificate in selected {
            let span = tracing::info_span!("renew", certificate = %certificate.name);
            let issuer = Issuer::new(client.clone(), solvers.clone());
            let planned = self
                .plan(&renewer, certificate, issuer, out)
                .instrument(span.clone())
                .await;
            match planned {
                Ok(Some((certificate, plan, key_algorithm))) => due.push(Due {
                    certificate,
                    plan,
                    key_algorithm,
                    span,
                }),
                Ok(None) => {}
                Err(error) => errors.push(error),
            }
        }
        if self.dry_run || due.is_empty() {
            challenge.shutdown().await;
            return into_result(checked, errors.len(), errors);
        }

        tracing::info!(certificates = due.len(), "renewing with {method_text}");
        if let Err(error) = challenge.start().await {
            let failed = errors.len() + due.len();
            errors.push(error);
            return into_result(checked, failed, errors);
        }
        let renewals = async {
            for due in due {
                let result = self
                    .renew(&renewer, due.certificate, due.plan, due.key_algorithm, out)
                    .instrument(due.span)
                    .await;
                if let Err(error) = result {
                    errors.push(error);
                }
            }
            Ok(())
        };
        challenge.run(Box::pin(renewals)).await?;
        into_result(checked, errors.len(), errors)
    }

    fn policy(&self) -> RenewalPolicy {
        RenewalPolicy {
            renew_before: self
                .days
                .map(|days| time::Duration::days(i64::from(days.get()))),
            ari: if self.no_ari {
                AriUsage::Ignore
            } else {
                AriUsage::Prefer
            },
            ..RenewalPolicy::default()
        }
    }

    /// Loads a stored certificate and works out what to request when renewing it.
    async fn select(&self, store: &FsStore, name: CertName) -> Result<Selected, CliError> {
        let bundle = match store.load_certificate(&name).await {
            Ok(Some(bundle)) => bundle,
            Ok(None) => return Err(CliError::CertificateNotFound { name }),
            Err(error) => return Err(renew_error(name, RenewError::Storage(error))),
        };
        let key_algorithm = self
            .key_type
            .map_or_else(|| current_algorithm(&bundle), KeyAlgorithm::from);
        match self.spec(&name, &bundle, key_algorithm) {
            Some(spec) => Ok(Selected {
                name,
                spec,
                key_algorithm,
            }),
            None => Err(CliError::NothingToRenew { name }),
        }
    }

    /// Plans the renewal of a certificate and prints the plan. Returns the certificate, the plan
    /// and the algorithm of the new key when it is to be renewed now. With the `mtc` feature,
    /// downloads the optional alternate chains of a certificate that is not renewed now when they
    /// are due, unless this is a dry run.
    async fn plan(
        &self,
        renewer: &Renewer<FsStore>,
        selected: Selected,
        issuer: Issuer,
        out: &mut impl Write,
    ) -> Result<Option<(ManagedCertificate, RenewalPlan, KeyAlgorithm)>, CliError> {
        let Selected {
            name,
            spec,
            key_algorithm,
        } = selected;
        let mut certificate = ManagedCertificate::new(name.clone(), spec, issuer);
        let plan = match renewer.plan(&mut certificate, log_event).await {
            Ok(plan) => plan,
            Err(error) => return Err(renew_error(name, error)),
        };
        writeln!(out, "{name}  {}", report::plan(&plan))?;
        if let Some(failure) = &plan.state().last_failure {
            writeln!(
                out,
                "  Last failure   {}: {}",
                report::rfc3339(failure.at),
                failure.message
            )?;
        }
        if !plan.is_due() && !self.force {
            #[cfg(feature = "mtc")]
            if !self.dry_run {
                download_alternates(renewer, &certificate, plan, out).await?;
            }
            return Ok(None);
        }
        self.challenge
            .check_subjects(certificate.spec().identifiers())
            .map_err(|source| CliError::RenewChallenge { name, source })?;
        Ok(Some((certificate, plan, key_algorithm)))
    }

    /// What to request for a stored certificate: its subjects, led by the one its name was
    /// derived from, so that it becomes the common name again. Returns `None` if the certificate
    /// names no subject.
    fn spec(
        &self,
        name: &CertName,
        bundle: &CertificateBundle,
        key_algorithm: KeyAlgorithm,
    ) -> Option<CertificateSpec> {
        let mut subjects = bundle.metadata().subjects.clone();
        if let Some(index) = subjects
            .iter()
            .position(|subject| CertName::from_subject(subject) == *name)
        {
            subjects[..=index].rotate_right(1);
        }
        let mut subjects = subjects.into_iter();
        let mut spec = CertificateSpec::new(subjects.next()?)
            .subjects(subjects)
            .key_algorithm(key_algorithm);
        if let Some(profile) = &self.profile {
            spec = spec.profile(profile.clone());
        }
        if let Some(issuer) = &self.preferred_chain {
            spec = spec.preferred_chain(issuer.clone());
        }
        Some(spec)
    }

    /// Renews one certificate and prints a summary.
    async fn renew(
        &self,
        renewer: &Renewer<FsStore>,
        mut certificate: ManagedCertificate,
        plan: RenewalPlan,
        key_algorithm: KeyAlgorithm,
        out: &mut impl Write,
    ) -> Result<(), CliError> {
        let name = certificate.name().clone();
        let deploy = async |_: &CertificateBundle| -> Result<(), BoxError> { Ok(()) };
        let bundle = match renewer
            .renew(&mut certificate, plan, deploy, log_event)
            .await
        {
            Ok(bundle) => bundle,
            Err(error) => return Err(renew_error(name, error)),
        };
        // Planning again fetches the new certificate's ARI window for the summary.
        let renewal = match renewer.plan(&mut certificate, log_event).await {
            Ok(plan) => report::plan(&plan),
            Err(error) => {
                tracing::warn!(
                    error = &error as &dyn Error,
                    "cannot read the new certificate back"
                );
                "unknown".to_owned()
            }
        };
        report::certificate(
            out,
            &format!("Certificate `{name}` renewed"),
            bundle.metadata(),
            &renewal,
            OffsetDateTime::now_utc(),
        )?;
        writeln!(out, "  Key algorithm  {key_algorithm}")?;
        writeln!(
            out,
            "  Saved to       {}",
            renewer.store().certificate_path(&name).display()
        )?;
        #[cfg(feature = "mtc")]
        mtc_report::bundle(out, &bundle, &renewer.store().credentials_path(&name))?;
        Ok(())
    }
}

/// Downloads the optional alternate chains of a certificate that are due, such as the
/// landmark-relative form of a Merkle Tree Certificate, saves them with the certificate and
/// prints what happened to each. A failure does not fail the command, as
/// draft-ietf-plants-merkle-tree-certs-09 §9.1 recommends: a later run downloads the chain.
#[cfg(feature = "mtc")]
async fn download_alternates(
    renewer: &Renewer<FsStore>,
    certificate: &ManagedCertificate,
    plan: RenewalPlan,
    out: &mut impl Write,
) -> io::Result<()> {
    let lines = RefCell::new(Vec::new());
    let deploy = async |_: &CertificateBundle| -> Result<(), BoxError> { Ok(()) };
    let on_event = async |event: &RenewalEvent<'_>| {
        renewal_log::log_renewal_event(event);
        if let Some(line) = mtc_report::alternate_event(event) {
            lines.borrow_mut().push(line);
        }
    };
    renewer
        .download_alternates(certificate, plan, deploy, on_event)
        .await;
    for line in lines.into_inner() {
        writeln!(out, "  Alternate      {line}")?;
    }
    Ok(())
}

async fn log_event(event: &RenewalEvent<'_>) {
    renewal_log::log_renewal_event(event);
}

/// Returns the algorithm of the certificate's current key, or the default for certificate keys
/// if the key cannot be read.
fn current_algorithm(bundle: &CertificateBundle) -> KeyAlgorithm {
    match PrivateKeyMaterial::from_pkcs8_pem(bundle.private_key_pem()) {
        Ok(key) => key.algorithm(),
        Err(error) => {
            tracing::warn!(
                error = &error as &dyn Error,
                "cannot read the current private key; the new one uses {}",
                KeyAlgorithm::CERTIFICATE_DEFAULT
            );
            KeyAlgorithm::CERTIFICATE_DEFAULT
        }
    }
}

fn renew_error(name: CertName, source: RenewError) -> CliError {
    CliError::Renew {
        name,
        source: Box::new(source),
    }
}

/// Returns the outcome of the command: success without errors, a single error as it is, and
/// several together. `failed` counts the certificates that could not be renewed.
fn into_result(checked: usize, failed: usize, mut errors: Vec<CliError>) -> Result<(), CliError> {
    if errors.len() == 1
        && failed <= 1
        && let Some(error) = errors.pop()
    {
        return Err(error);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(CliError::Renewals {
            failed,
            checked,
            errors,
        })
    }
}
