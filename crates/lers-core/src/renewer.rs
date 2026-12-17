use std::error::Error;

use lers_http::HttpTransport;
use lers_proto::AriCertId;
#[cfg(feature = "mtc")]
use lers_storage::AlternateDownload;
use lers_storage::{
    CertMetadata, CertName, CertStore, CertificateBundle, RenewalFailure, RenewalState,
    RenewalStateStore,
};
use time::OffsetDateTime;
#[cfg(feature = "mtc")]
use url::Url;

use crate::acme_client::AcmeClient;
use crate::certificate_spec::CertificateSpec;
use crate::client_state::AccountBound;
use crate::core_error::BoxError;
use crate::issue_event::IssueEvent;
use crate::managed_certificate::ManagedCertificate;
#[cfg(feature = "mtc")]
use crate::optional_alternate::OptionalAlternate;
use crate::renew_error::RenewError;
use crate::renewal_event::{RenewalEvent, RenewalTrigger};
use crate::renewal_policy::{AriUsage, RenewalDecision, RenewalPolicy, RenewalReason};
use crate::renewal_timing;

/// Keeps certificates valid.
///
/// For each [`ManagedCertificate`], a check:
///
/// 1. loads the certificate and its [`RenewalState`] from the store, and publishes a version not
///    published before to the certificate's [`CertWatch`](crate::CertWatch);
/// 2. fetches the CA's ARI response when it is due (RFC 9773 §4.3): right after issuance, then as
///    the CA's `Retry-After` directs, kept between one minute and one day, with backoff after
///    errors;
/// 3. decides with the [`RenewalPolicy`], which picks a random time inside the ARI window. The
///    random value is saved with the state, so the pick stays the same across checks and
///    restarts. A certificate that lacks an identifier of its [`CertificateSpec`] is due at once;
///    extra identifiers wait for the next regular renewal;
/// 4. when the certificate is missing or due, issues a new one with its [`Issuer`](crate::Issuer),
///    naming the old certificate in `replaces` when the CA's ARI endpoint recognized it, saves it,
///    publishes it and calls the deploy hook.
///
/// A failed attempt delays the next one by five minutes, doubling up to six hours, or as long as
/// the CA's `Retry-After` says if that is longer, as with `rateLimited` errors. The consecutive
/// failures are saved with the state, so restarting does not retry early.
///
/// With the `mtc` feature, a check that issues nothing, or follows a renewal, also downloads the
/// certificate's optional alternate chains that are due, such as the landmark-relative form of a
/// Merkle Tree Certificate; see [`download_alternates`](Self::download_alternates).
///
/// The renewer holds no state of its own: everything lives in the store and the managed
/// certificates, and every decision reads the current time. Two renewers must not manage the
/// same certificate in the same store at the same time; processes that share the directory of an
/// `FsStore` take its lock first (`FsStore::try_lock`).
#[derive(Clone, Debug)]
pub struct Renewer<S> {
    store: S,
    policy: RenewalPolicy,
    now: fn() -> OffsetDateTime,
}

/// What a check found out before issuing anything; see [`Renewer::plan`].
#[derive(Debug)]
pub struct RenewalPlan {
    /// The stored certificate, boxed because plans are moved through several layers of futures.
    current: Option<Box<CertificateBundle>>,
    state: RenewalState,
    action: PlannedAction,
    next_check: OffsetDateTime,
}

/// What a [`RenewalPlan`] says to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlannedAction {
    /// No certificate is stored: issue the first one.
    Issue,
    /// Renew now.
    RenewNow {
        /// Why the certificate is due.
        reason: RenewalReason,
    },
    /// Not due yet.
    RenewAt {
        /// When the certificate becomes due.
        at: OffsetDateTime,
        /// What determined the time.
        reason: RenewalReason,
    },
    /// Due, but earlier failures delay the next attempt.
    BackingOff {
        /// Earliest time of the next attempt.
        until: OffsetDateTime,
    },
}

/// Result of [`Renewer::check`].
#[derive(Debug)]
#[non_exhaustive]
pub struct Checked {
    /// What happened.
    pub outcome: CheckOutcome,
    /// When to check the certificate again.
    pub next_check: OffsetDateTime,
}

/// What [`Renewer::check`] did.
#[derive(Debug)]
#[non_exhaustive]
pub enum CheckOutcome {
    /// Nothing: the certificate is not due yet.
    Scheduled {
        /// When the certificate becomes due.
        at: OffsetDateTime,
        /// What determined the time.
        reason: RenewalReason,
    },
    /// Nothing: the certificate is due, but earlier failures delay the next attempt.
    BackingOff {
        /// Earliest time of the next attempt.
        until: OffsetDateTime,
    },
    /// A new certificate was issued, saved and published.
    Renewed {
        /// Metadata of the new certificate.
        metadata: CertMetadata,
    },
    /// The check or the renewal failed.
    Failed {
        /// Cause of the failure.
        error: RenewError,
    },
}

impl RenewalPlan {
    /// Returns the metadata of the stored certificate, or `None` if none is stored.
    #[must_use]
    pub fn metadata(&self) -> Option<&CertMetadata> {
        self.current.as_deref().map(CertificateBundle::metadata)
    }

    /// Returns the renewal state the plan is based on.
    #[must_use]
    pub fn state(&self) -> &RenewalState {
        &self.state
    }

    /// Returns what to do.
    #[must_use]
    pub fn action(&self) -> PlannedAction {
        self.action
    }

    /// Returns whether a certificate should be issued now.
    #[must_use]
    pub fn is_due(&self) -> bool {
        matches!(
            self.action,
            PlannedAction::Issue | PlannedAction::RenewNow { .. }
        )
    }

    /// Returns when to check the certificate again if nothing is issued now: when it becomes
    /// due, when the backoff ends or when the ARI response is fetched next, whichever comes
    /// first.
    #[must_use]
    pub fn next_check(&self) -> OffsetDateTime {
        self.next_check
    }
}

impl<S: CertStore + RenewalStateStore> Renewer<S> {
    /// Creates a renewer that keeps certificates and renewal state in `store`.
    #[must_use]
    pub fn new(store: S, policy: RenewalPolicy) -> Self {
        Self {
            store,
            policy,
            now: OffsetDateTime::now_utc,
        }
    }

    /// Uses `now` for renewal scheduling instead of the system clock. This does not change
    /// transport timeouts or the clock used by the issuer.
    #[must_use]
    pub fn with_clock(mut self, now: fn() -> OffsetDateTime) -> Self {
        self.now = now;
        self
    }

    /// Returns the store.
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Returns the renewal policy.
    #[must_use]
    pub fn policy(&self) -> &RenewalPolicy {
        &self.policy
    }

    /// Checks a certificate and renews it if it is missing or due; see the
    /// [type documentation](Self).
    ///
    /// `deploy` is called with every new certificate after it was saved and published, and with
    /// the `mtc` feature also with every new version that adds a downloaded optional alternate
    /// chain; a failure is reported to `on_event` and does not undo the renewal. As with
    /// [`Issuer::issue_with_events`](crate::Issuer::issue_with_events), the hooks may borrow local
    /// state, which keeps the future from being `Send`.
    pub async fn check<T, D, E>(
        &self,
        certificate: &mut ManagedCertificate<T>,
        deploy: D,
        on_event: E,
    ) -> Checked
    where
        T: HttpTransport,
        D: AsyncFn(&CertificateBundle) -> Result<(), BoxError>,
        E: AsyncFn(&RenewalEvent<'_>),
    {
        let plan = match self.plan(certificate, &on_event).await {
            Ok(plan) => plan,
            Err(error) => {
                return failed_check(error, (self.now)() + renewal_timing::FIRST_FAILURE_BACKOFF);
            }
        };
        let (outcome, plan) = match plan.action {
            PlannedAction::RenewAt { at, reason } => {
                (CheckOutcome::Scheduled { at, reason }, Some(plan))
            }
            PlannedAction::BackingOff { until } => (CheckOutcome::BackingOff { until }, Some(plan)),
            PlannedAction::Issue | PlannedAction::RenewNow { .. } => {
                match self.attempt(certificate, plan, &deploy, &on_event).await {
                    Ok(bundle) => (
                        CheckOutcome::Renewed {
                            metadata: bundle.metadata().clone(),
                        },
                        // Planning again fetches the new certificate's ARI response right away.
                        self.plan(certificate, &on_event).await.ok(),
                    ),
                    Err((error, retry_at)) => return failed_check(error, retry_at),
                }
            }
        };
        let Some(plan) = plan else {
            return Checked {
                outcome,
                next_check: (self.now)() + renewal_timing::FIRST_FAILURE_BACKOFF,
            };
        };
        let next_check = plan.next_check;
        #[cfg(feature = "mtc")]
        let next_check = match self
            .download_alternates(certificate, plan, &deploy, &on_event)
            .await
        {
            Some(next_download) => next_check.min(next_download),
            None => next_check,
        };
        Checked {
            outcome,
            next_check,
        }
    }

    /// Runs the first part of a check without issuing anything: loads the certificate and its
    /// state, publishes a new version, fetches ARI when it is due and decides.
    ///
    /// # Errors
    ///
    /// Returns [`RenewError::Storage`] if the certificate cannot be read. Failures to read or
    /// save the renewal state and to fetch ARI are only reported to `on_event`.
    pub async fn plan<T, E>(
        &self,
        certificate: &mut ManagedCertificate<T>,
        on_event: E,
    ) -> Result<RenewalPlan, RenewError>
    where
        T: HttpTransport,
        E: AsyncFn(&RenewalEvent<'_>),
    {
        let name = certificate.name().clone();
        let current = self
            .store
            .load_certificate(&name)
            .await
            .map_err(RenewError::Storage)?
            .map(Box::new);
        let metadata = current.as_deref().map(CertificateBundle::metadata);
        let serial = metadata.map(|metadata| metadata.serial_hex.clone());
        let mut state = match self.store.load_renewal_state(&name).await {
            Ok(state) => state.unwrap_or_default(),
            Err(error) => {
                on_event(&RenewalEvent::StateUnreadable { error: &error }).await;
                RenewalState::default()
            }
        };
        // The state describes another certificate, which was replaced or removed meanwhile.
        let mut changed = state.serial_hex != serial;
        if changed {
            state = fresh_state(serial);
        }
        if let Some(bundle) = &current {
            publish(certificate, bundle, &on_event).await;
        }

        let now = (self.now)();
        let ari = metadata
            .and_then(|metadata| self.ari_target(certificate.issuer().client(), metadata, now));
        if let Some(cert_id) = ari
            && state
                .next_renewal_info_fetch
                .is_none_or(|next_fetch| next_fetch <= now)
        {
            refresh_renewal_info(
                certificate.issuer().client(),
                cert_id,
                self.now,
                &mut state,
                &on_event,
            )
            .await;
            changed = true;
        }
        if changed {
            self.save_state(&name, &state, &on_event).await;
        }

        if let Some(metadata) = metadata
            && let Some(renew_before) = self.policy.renew_before
            && self.policy.ignores_renew_before(metadata)
        {
            on_event(&RenewalEvent::RenewBeforeIgnored {
                renew_before,
                lifetime: metadata.lifetime(),
            })
            .await;
        }
        let now = (self.now)();
        let action = match metadata {
            None => PlannedAction::Issue,
            Some(metadata) => {
                match self
                    .policy
                    .decide(metadata, state.renewal_info.as_ref(), now, state.entropy)
                {
                    RenewalDecision::RenewNow { reason } => PlannedAction::RenewNow { reason },
                    RenewalDecision::RenewAt { .. }
                        if lacks_subjects(metadata, certificate.spec()) =>
                    {
                        PlannedAction::RenewNow {
                            reason: RenewalReason::SubjectsChanged,
                        }
                    }
                    RenewalDecision::RenewAt { at, reason } => {
                        PlannedAction::RenewAt { at, reason }
                    }
                }
            }
        };
        let action = match action {
            PlannedAction::Issue | PlannedAction::RenewNow { .. }
                if let Some(until) = state.retry_at
                    && until > now =>
            {
                PlannedAction::BackingOff { until }
            }
            action => action,
        };
        let next_fetch = ari.and(state.next_renewal_info_fetch);
        let next_check = match action {
            PlannedAction::Issue | PlannedAction::RenewNow { .. } => now,
            PlannedAction::RenewAt { at: time, .. } | PlannedAction::BackingOff { until: time } => {
                next_fetch.map_or(time, |next_fetch| time.min(next_fetch))
            }
        };
        Ok(RenewalPlan {
            current,
            state,
            action,
            next_check,
        })
    }

    /// Lifts the delay that earlier failures put on the next automatic attempt to renew the
    /// certificate, for example after the configuration was fixed, and returns whether there was
    /// one. A delay the CA asked for with `Retry-After`, as with `rateLimited` errors, stays. The
    /// failures still count, so another one delays the next attempt longer.
    ///
    /// # Errors
    ///
    /// Returns [`RenewError::Storage`] if the renewal state cannot be read or saved.
    pub async fn clear_backoff(&self, name: &CertName) -> Result<bool, RenewError> {
        let Some(mut state) = self
            .store
            .load_renewal_state(name)
            .await
            .map_err(RenewError::Storage)?
        else {
            return Ok(false);
        };
        if state.retry_at.is_none() || state.retry_at_from_ca {
            return Ok(false);
        }
        state.retry_at = None;
        self.store
            .save_renewal_state(name, &state)
            .await
            .map_err(RenewError::Storage)?;
        Ok(true)
    }

    /// Issues a new certificate now, whatever `plan` decided, then saves, publishes and deploys
    /// it like [`check`](Self::check). `plan` must come from [`plan`](Self::plan) for the same
    /// certificate.
    ///
    /// A failure is recorded in the renewal state and delays the next automatic attempt, but not
    /// the next call to this method.
    ///
    /// # Errors
    ///
    /// Returns [`RenewError::Issue`] if issuance fails and [`RenewError::Storage`] if the new
    /// certificate cannot be saved.
    pub async fn renew<T, D, E>(
        &self,
        certificate: &mut ManagedCertificate<T>,
        plan: RenewalPlan,
        deploy: D,
        on_event: E,
    ) -> Result<CertificateBundle, RenewError>
    where
        T: HttpTransport,
        D: AsyncFn(&CertificateBundle) -> Result<(), BoxError>,
        E: AsyncFn(&RenewalEvent<'_>),
    {
        self.attempt(certificate, plan, &deploy, &on_event)
            .await
            .map_err(|(error, _)| error)
    }

    /// Issues, saves, publishes and deploys a certificate. On failure, returns the error and the
    /// earliest time of the next automatic attempt.
    async fn attempt<T, D, E>(
        &self,
        certificate: &mut ManagedCertificate<T>,
        plan: RenewalPlan,
        deploy: &D,
        on_event: &E,
    ) -> Result<CertificateBundle, (RenewError, OffsetDateTime)>
    where
        T: HttpTransport,
        D: AsyncFn(&CertificateBundle) -> Result<(), BoxError>,
        E: AsyncFn(&RenewalEvent<'_>),
    {
        let name = certificate.name().clone();
        let trigger = match plan.action {
            PlannedAction::Issue => RenewalTrigger::Missing,
            PlannedAction::RenewNow { reason } => RenewalTrigger::Due(reason),
            PlannedAction::RenewAt { .. } | PlannedAction::BackingOff { .. } => {
                RenewalTrigger::Forced
            }
        };
        // Only name a certificate the CA's ARI endpoint recognized: CAs reject orders that
        // replace a certificate they do not know, such as one from another CA.
        let replaces = plan
            .metadata()
            .filter(|_| self.policy.ari == AriUsage::Prefer && plan.state.renewal_info.is_some())
            .and_then(|metadata| metadata.ari_cert_id.clone());
        on_event(&RenewalEvent::Renewing {
            trigger,
            replaces: replaces.as_ref(),
        })
        .await;
        let mut request = certificate.spec().issue_request();
        if let Some(cert_id) = replaces {
            request = request.replaces(cert_id);
        }
        let issued = certificate
            .issuer()
            .issue_with_events(request, async |event: &IssueEvent<'_>| {
                on_event(&RenewalEvent::Issue(event)).await;
            })
            .await
            .map_err(RenewError::Issue);
        let saved = match issued {
            Ok(issued) => match issued.into_bundle(name.clone()) {
                Ok(bundle) => self
                    .store
                    .save_certificate(&bundle)
                    .await
                    .map(|()| bundle)
                    .map_err(RenewError::Storage),
                Err(error) => Err(RenewError::Storage(error)),
            },
            Err(error) => Err(error),
        };
        let bundle = match saved {
            Ok(bundle) => bundle,
            Err(error) => {
                let mut state = plan.state;
                let retry_at = record_failure(&mut state, &error, (self.now)());
                self.save_state(&name, &state, on_event).await;
                return Err((error, retry_at));
            }
        };
        let state = fresh_state(Some(bundle.metadata().serial_hex.clone()));
        self.save_state(&name, &state, on_event).await;
        on_event(&RenewalEvent::Renewed {
            metadata: bundle.metadata(),
        })
        .await;
        publish(certificate, &bundle, on_event).await;
        if let Err(error) = deploy(&bundle).await {
            on_event(&RenewalEvent::DeployFailed { error: &error }).await;
        }
        Ok(bundle)
    }

    /// Returns the ARI CertID to fetch for the stored certificate, if ARI applies to it: the
    /// policy prefers ARI, the CA offers it, the certificate has a CertID and has not expired
    /// (RFC 9773 §4.3 forbids fetching after expiry).
    fn ari_target<'metadata, T: HttpTransport>(
        &self,
        client: &AcmeClient<AccountBound, T>,
        metadata: &'metadata CertMetadata,
        now: OffsetDateTime,
    ) -> Option<&'metadata AriCertId> {
        (self.policy.ari == AriUsage::Prefer
            && client.directory().renewal_info.is_some()
            && metadata.not_after > now)
            .then_some(metadata.ari_cert_id.as_ref())
            .flatten()
    }

    async fn save_state<E>(&self, name: &CertName, state: &RenewalState, on_event: &E)
    where
        E: AsyncFn(&RenewalEvent<'_>),
    {
        if let Err(error) = self.store.save_renewal_state(name, state).await {
            on_event(&RenewalEvent::StateNotSaved { error: &error }).await;
        }
    }
}

#[cfg(feature = "mtc")]
impl<S: CertStore + RenewalStateStore> Renewer<S> {
    /// Downloads the optional alternate chains (draft-ietf-plants-merkle-tree-certs-09 §9.1) of
    /// the planned certificate that are due, such as the landmark-relative form of a Merkle Tree
    /// Certificate, saves them with the certificate as a new version and calls `deploy` with it.
    /// `plan` must come from [`plan`](Self::plan) for the same certificate.
    /// [`check`](Self::check) does this for every certificate it does not renew, and right after
    /// a renewal.
    ///
    /// A chain is due at the first check after issuance. While the CA answers that it is not
    /// ready yet (HTTP 202), it is due again when the CA's `Retry-After` says, kept between one
    /// minute and one day, or after 15 minutes without it; a landmark-relative certificate
    /// becomes available after the CA's next landmark. Failed downloads back off like ARI fetches.
    /// Nothing is downloaded once the certificate has expired.
    ///
    /// The certificate's [`CertWatch`](crate::CertWatch) keeps serving the chain the order
    /// returned: choosing between the forms of a certificate for each client takes trust anchor
    /// IDs, which rustls does not support yet. `FsStore` adds every chain to the certificate's PEM
    /// credential list for servers that do.
    ///
    /// Returns when the next download is due, or `None` if no chain is waiting. Failures are only
    /// reported to `on_event`.
    pub async fn download_alternates<T, D, E>(
        &self,
        certificate: &ManagedCertificate<T>,
        plan: RenewalPlan,
        deploy: D,
        on_event: E,
    ) -> Option<OffsetDateTime>
    where
        T: HttpTransport,
        D: AsyncFn(&CertificateBundle) -> Result<(), BoxError>,
        E: AsyncFn(&RenewalEvent<'_>),
    {
        let RenewalPlan {
            current, mut state, ..
        } = plan;
        let mut bundle = current?;
        let now = (self.now)();
        if bundle.metadata().not_after <= now {
            return None;
        }
        let waiting: Vec<Url> = bundle
            .optional_alternates()
            .iter()
            .filter(|alternate| alternate.path().is_none())
            .map(|alternate| alternate.url().clone())
            .collect();
        let scheduled = state.alternate_downloads.len();
        state
            .alternate_downloads
            .retain(|download| waiting.contains(&download.url));
        let mut changed = state.alternate_downloads.len() != scheduled;
        let mut downloaded = Vec::new();
        for url in waiting {
            if find_download(&state, &url).is_some_and(|download| download.next_attempt > now) {
                continue;
            }
            changed = true;
            let fetched = certificate
                .issuer()
                .client()
                .download_optional_alternate(&url, bundle.chain_pem())
                .await;
            let now = (self.now)();
            let failures = find_download(&state, &url).map_or(0, |download| download.failures);
            match fetched {
                Ok(OptionalAlternate::Ready(chain)) => {
                    match bundle.set_alternate_chain(&url, &chain.chain_pem, chain.properties) {
                        Ok(()) => downloaded.push(url),
                        Err(error) => {
                            let next_attempt = schedule_download(
                                &mut state,
                                &url,
                                now + renewal_timing::failure_backoff(failures + 1, entropy()),
                                failures + 1,
                            );
                            on_event(&RenewalEvent::AlternateNotSaved {
                                url: &url,
                                error: &error,
                                next_attempt,
                            })
                            .await;
                        }
                    }
                }
                Ok(OptionalAlternate::Pending { retry_after }) => {
                    let next_attempt = schedule_download(
                        &mut state,
                        &url,
                        now + renewal_timing::alternate_interval(retry_after, now),
                        0,
                    );
                    on_event(&RenewalEvent::AlternatePending {
                        url: &url,
                        next_attempt,
                    })
                    .await;
                }
                Err(error) => {
                    let next_attempt = schedule_download(
                        &mut state,
                        &url,
                        now + renewal_timing::alternate_retry(&error, failures + 1, now),
                        failures + 1,
                    );
                    on_event(&RenewalEvent::AlternateFailed {
                        url: &url,
                        error: &error,
                        next_attempt,
                    })
                    .await;
                }
            }
        }
        if !downloaded.is_empty() {
            self.save_alternates(&bundle, &downloaded, &mut state, &deploy, &on_event)
                .await;
        }
        if changed {
            self.save_state(bundle.name(), &state, &on_event).await;
        }
        state
            .alternate_downloads
            .iter()
            .map(|download| download.next_attempt)
            .min()
    }

    /// Saves a bundle with newly downloaded optional alternate chains and deploys it. If the
    /// bundle cannot be saved, schedules the chains to be downloaded again.
    async fn save_alternates<D, E>(
        &self,
        bundle: &CertificateBundle,
        downloaded: &[Url],
        state: &mut RenewalState,
        deploy: &D,
        on_event: &E,
    ) where
        D: AsyncFn(&CertificateBundle) -> Result<(), BoxError>,
        E: AsyncFn(&RenewalEvent<'_>),
    {
        if let Err(error) = self.store.save_certificate(bundle).await {
            let now = (self.now)();
            for url in downloaded {
                let failures =
                    find_download(state, url).map_or(0, |download| download.failures) + 1;
                let next_attempt = schedule_download(
                    state,
                    url,
                    now + renewal_timing::failure_backoff(failures, entropy()),
                    failures,
                );
                on_event(&RenewalEvent::AlternateNotSaved {
                    url,
                    error: &error,
                    next_attempt,
                })
                .await;
            }
            return;
        }
        state
            .alternate_downloads
            .retain(|download| !downloaded.contains(&download.url));
        for alternate in bundle.optional_alternates() {
            if let Some(path) = alternate.path()
                && downloaded.contains(alternate.url())
            {
                on_event(&RenewalEvent::AlternateDownloaded {
                    url: alternate.url(),
                    path,
                })
                .await;
            }
        }
        if let Err(error) = deploy(bundle).await {
            on_event(&RenewalEvent::DeployFailed { error: &error }).await;
        }
    }
}

/// Returns when the renewer downloads the optional alternate chain from `url` again.
#[cfg(feature = "mtc")]
fn find_download<'state>(
    state: &'state RenewalState,
    url: &Url,
) -> Option<&'state AlternateDownload> {
    state
        .alternate_downloads
        .iter()
        .find(|download| download.url == *url)
}

/// Schedules the next attempt to download the optional alternate chain from `url` and returns its
/// time.
#[cfg(feature = "mtc")]
fn schedule_download(
    state: &mut RenewalState,
    url: &Url,
    next_attempt: OffsetDateTime,
    failures: u32,
) -> OffsetDateTime {
    let download = AlternateDownload::new(url.clone(), next_attempt, failures);
    match state
        .alternate_downloads
        .iter_mut()
        .find(|download| download.url == *url)
    {
        Some(scheduled) => *scheduled = download,
        None => state.alternate_downloads.push(download),
    }
    next_attempt
}

/// Fetches the ARI response into `state` and schedules the next fetch.
async fn refresh_renewal_info<T, E>(
    client: &AcmeClient<AccountBound, T>,
    cert_id: &AriCertId,
    clock: fn() -> OffsetDateTime,
    state: &mut RenewalState,
    on_event: &E,
) where
    T: HttpTransport,
    E: AsyncFn(&RenewalEvent<'_>),
{
    let fetched = client.fetch_renewal_info(cert_id).await;
    let now = clock();
    match fetched {
        Ok(response) => {
            let window = response.renewal_info.suggested_window;
            if window.end > window.start {
                let next_fetch =
                    now + renewal_timing::renewal_info_interval(response.retry_after, now);
                state.renewal_info_failures = 0;
                state.next_renewal_info_fetch = Some(next_fetch);
                let renewal_info = state.renewal_info.insert(response.renewal_info);
                on_event(&RenewalEvent::RenewalInfoFetched {
                    renewal_info,
                    next_fetch,
                })
                .await;
            } else {
                // RFC 9773 §4.2: treat it as if no response had arrived.
                let next_fetch = now + renewal_timing::LONG_TERM_RENEWAL_INFO_INTERVAL;
                state.renewal_info_failures = state.renewal_info_failures.saturating_add(1);
                state.next_renewal_info_fetch = Some(next_fetch);
                on_event(&RenewalEvent::RenewalInfoInvalid { next_fetch }).await;
            }
        }
        Err(error) => {
            state.renewal_info_failures = state.renewal_info_failures.saturating_add(1);
            let next_fetch =
                now + renewal_timing::renewal_info_retry(&error, state.renewal_info_failures, now);
            state.next_renewal_info_fetch = Some(next_fetch);
            on_event(&RenewalEvent::RenewalInfoFailed {
                error: &error,
                next_fetch,
            })
            .await;
        }
    }
}

/// Publishes `bundle` to the certificate's watch unless that version was published already.
async fn publish<T, E>(
    certificate: &mut ManagedCertificate<T>,
    bundle: &CertificateBundle,
    on_event: &E,
) where
    T: HttpTransport,
    E: AsyncFn(&RenewalEvent<'_>),
{
    let metadata = bundle.metadata();
    if certificate.published_serial() == Some(metadata.serial_hex.as_str()) {
        return;
    }
    match certificate
        .watch()
        .publish_pem(bundle.chain_pem(), bundle.private_key_pem())
    {
        Ok(()) => {
            certificate.set_published_serial(metadata.serial_hex.clone());
            on_event(&RenewalEvent::Published { metadata }).await;
        }
        Err(error) => on_event(&RenewalEvent::PublishFailed { error: &error }).await,
    }
}

/// Whether the certificate lacks an identifier that the spec requests. Extra identifiers do not
/// count: they go away with the next regular renewal, whereas renewing for them would never end
/// with a CA that adds identifiers of its own.
fn lacks_subjects(metadata: &CertMetadata, spec: &CertificateSpec) -> bool {
    spec.identifiers()
        .any(|subject| !metadata.subjects.contains(subject))
}

/// Returns the initial state for the certificate with this serial number.
fn fresh_state(serial_hex: Option<String>) -> RenewalState {
    let mut state = RenewalState::default();
    state.serial_hex = serial_hex;
    state.entropy = entropy();
    state
}

/// Records a failed attempt and returns the earliest time of the next one.
fn record_failure(
    state: &mut RenewalState,
    error: &RenewError,
    now: OffsetDateTime,
) -> OffsetDateTime {
    state.failures = state.failures.saturating_add(1);
    let backoff = renewal_timing::failure_backoff(state.failures, entropy());
    let requested = match error {
        RenewError::Issue(error) => error
            .retry_after()
            .map(|retry_after| retry_after.delay_from(now)),
        RenewError::Storage(_) => None,
    };
    let (delay, from_ca) = match requested {
        Some(requested) if requested > backoff => (requested, true),
        _ => (backoff, false),
    };
    let retry_at = now + delay;
    state.retry_at = Some(retry_at);
    state.retry_at_from_ca = from_ca;
    state.last_failure = Some(RenewalFailure::new(now, error_chain(error)));
    retry_at
}

fn failed_check(error: RenewError, next_check: OffsetDateTime) -> Checked {
    Checked {
        outcome: CheckOutcome::Failed { error },
        next_check,
    }
}

/// Random value for the renewal state. Without a random source, the current time still spreads
/// renewals of different certificates.
fn entropy() -> u64 {
    lers_crypto::secure_random_u64().unwrap_or_else(|_| {
        u64::try_from(
            OffsetDateTime::now_utc()
                .unix_timestamp_nanos()
                .rem_euclid(1 << 64),
        )
        .unwrap_or_default()
    })
}

/// Renders an error and its causes on one line.
fn error_chain(error: &dyn Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}
