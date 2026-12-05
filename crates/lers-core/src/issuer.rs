use std::fmt::{self, Debug, Formatter};
use std::time::Duration;

use futures_util::future::join_all;
use lers_crypto::Csr;
use lers_http::{HttpTransport, ReqwestTransport};
use lers_proto::{
    AcmeErrorCode, Authorization, AuthorizationStatus, Challenge, ChallengeStatus, NewOrder,
    SubjectId,
};
use lers_solver::ChallengeSolver;
use time::OffsetDateTime;
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;
use url::Url;

use crate::acme_client::AcmeClient;
use crate::client_state::AccountBound;
use crate::core_error::CoreError;
use crate::issue_error::IssueError;
use crate::issue_event::{IssueEvent, ReplacesOmitted};
use crate::issue_options::{IssueOptions, UnlistedProfile};
use crate::issue_request::{IssueParts, IssueRequest};
use crate::issued_certificate::{self, IssuedCertificate};
use crate::order_flow::{self, CertificateChain, OrderFlow, PendingProgress, ProcessingProgress};
use crate::order_state::{Pending, Ready, Valid};
use crate::retry_after::RetryAfter;
use crate::solver_set::SolverSet;

/// Upper bound on one authorization deactivation request after a failed issuance.
const DEACTIVATION_TIMEOUT: Duration = Duration::from_secs(30);
/// Shortest delay between two polls, so a zero `Retry-After` or poll interval cannot spin.
const MIN_POLL_DELAY: Duration = Duration::from_millis(10);
/// Stand-in deadline for timeouts too large to add to the current time.
const FAR_FUTURE: Duration = Duration::from_hours(100 * 365 * 24);

/// Issuance engine: drives one ACME order from creation to the downloaded certificate.
///
/// For each [`IssueRequest`], [`issue`](Self::issue):
///
/// 1. checks the requested profile against the CA's directory, and leaves `replaces` out if the
///    CA does not advertise ARI (RFC 9773 §5);
/// 2. builds the CSR on a blocking thread before contacting the CA, so a bad request costs no
///    CA quota;
/// 3. creates the order, retrying once without `replaces` if the CA answers `alreadyReplaced`;
/// 4. validates the authorizations concurrently: valid ones are reused, and each pending one is
///    solved by the first suitable solver of the [`SolverSet`] while a
///    [`ChallengeLease`](lers_solver::ChallengeLease) keeps its resources alive, then polled until
///    the CA decides;
/// 5. waits for the order to become ready, submits the CSR and polls until the certificate is
///    issued;
/// 6. downloads the certificate chain, switching to an alternate chain (RFC 8555 §7.4.2) when a
///    preferred issuer was requested and offered. With the `mtc` feature, it keeps the chain's
///    certificate properties and the URLs of the optional alternate chains, without fetching
///    them: the landmark-relative form of a Merkle Tree Certificate usually becomes available only
///    after the CA's next landmark.
///
/// Polls honor the CA's `Retry-After` and otherwise back off up to
/// [`IssueOptions::max_poll_interval`], and the whole run is bounded by
/// [`IssueOptions::timeout`]. When an authorization fails, the others stop early, every challenge
/// lease is released before `issue` returns, and authorizations left pending are deactivated
/// (RFC 8555 §7.5.2) so they do not count against the CA's limits on pending authorizations. If
/// the `issue` future is dropped instead, the leases hand their cleanup to the
/// [`CleanupReaper`](lers_solver::CleanupReaper).
///
/// One issuer serves one account; it can run several issuances at the same time.
pub struct Issuer<T: HttpTransport = ReqwestTransport> {
    client: AcmeClient<AccountBound, T>,
    solvers: SolverSet,
    options: IssueOptions,
}

impl<T: HttpTransport> Issuer<T> {
    /// Creates an issuer for the account bound to `client`, with default options.
    #[must_use]
    pub fn new(client: AcmeClient<AccountBound, T>, solvers: SolverSet) -> Self {
        Self {
            client,
            solvers,
            options: IssueOptions::default(),
        }
    }

    /// Replaces the options.
    #[must_use]
    pub fn with_options(mut self, options: IssueOptions) -> Self {
        self.options = options;
        self
    }

    /// Returns the ACME client.
    #[must_use]
    pub fn client(&self) -> &AcmeClient<AccountBound, T> {
        &self.client
    }

    /// Returns the options.
    #[must_use]
    pub fn options(&self) -> &IssueOptions {
        &self.options
    }

    /// Issues a certificate.
    ///
    /// # Errors
    ///
    /// Returns [`IssueError`]; see [`issue_with_events`](Self::issue_with_events).
    pub async fn issue(&self, request: IssueRequest) -> Result<IssuedCertificate, IssueError> {
        self.issue_with_events(request, async |_: &IssueEvent<'_>| {})
            .await
    }

    /// Issues a certificate, reporting progress to `on_event`.
    ///
    /// Events for different authorizations can interleave, and `on_event` may be called again
    /// before an earlier call has finished.
    ///
    /// To run the issuance on its own task, give the hook ownership of its state, for example
    /// with an `async move` closure that holds an `Arc`. rustc cannot currently prove the future
    /// `Send` when the hook borrows a local variable.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use std::sync::atomic::{AtomicUsize, Ordering};
    /// # use lers_core::{IssueEvent, IssueRequest, Issuer};
    /// # async fn demo(issuer: Arc<Issuer>, request: IssueRequest) {
    /// let validated = Arc::new(AtomicUsize::new(0));
    /// let counter = Arc::clone(&validated);
    /// let task = tokio::spawn(async move {
    ///     issuer
    ///         .issue_with_events(request, async move |event: &IssueEvent<'_>| {
    ///             if let IssueEvent::AuthorizationValid { .. } = event {
    ///                 counter.fetch_add(1, Ordering::Relaxed);
    ///             }
    ///         })
    ///         .await
    /// });
    /// # let _ = task.await;
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`IssueError::UnlistedProfile`] if the CA does not advertise the requested profile;
    /// - [`IssueError::Csr`] if the CSR or the certificate key cannot be built;
    /// - [`IssueError::NoSolver`], [`IssueError::Solver`], [`IssueError::ChallengeFailed`],
    ///   [`IssueError::AuthorizationUnusable`], [`IssueError::Authorization`] or
    ///   [`IssueError::AuthorizationFetch`] if an authorization cannot be completed;
    /// - [`IssueError::Timeout`] if the run exceeds [`IssueOptions::timeout`];
    /// - [`IssueError::Core`] if creating, finalizing or downloading the order fails.
    pub async fn issue_with_events<F>(
        &self,
        request: IssueRequest,
        on_event: F,
    ) -> Result<IssuedCertificate, IssueError>
    where
        F: AsyncFn(&IssueEvent<'_>),
    {
        let deadline = Deadline::after(self.options.timeout);
        let IssueParts {
            csr,
            identifiers,
            profile,
            replaces,
            preferred_chain,
        } = request.into_parts();
        self.check_profile(profile.as_deref())?;
        let replaces = match replaces {
            Some(_) if self.client.directory().renewal_info.is_none() => {
                on_event(&IssueEvent::ReplacesOmitted {
                    reason: ReplacesOmitted::AriUnsupported,
                })
                .await;
                None
            }
            replaces => replaces,
        };
        // Key generation, RSA in particular, would otherwise block the async runtime.
        let csr = tokio::task::spawn_blocking(move || csr.build())
            .await
            .map_err(IssueError::CsrTask)?
            .map_err(IssueError::Csr)?;

        let new_order = NewOrder {
            identifiers,
            profile,
            replaces,
            ..NewOrder::default()
        };
        let order = deadline
            .run(self.create_order(new_order, &on_event))
            .await?;
        on_event(&IssueEvent::OrderCreated {
            url: order.url(),
            order: order.order(),
        })
        .await;
        self.authorize(&order, deadline, &on_event).await?;
        let order = deadline.run(self.await_ready(order, deadline)).await?;
        on_event(&IssueEvent::Finalizing { url: order.url() }).await;
        let order = deadline.run(self.finalize(order, &csr, deadline)).await?;
        let download = deadline
            .run(self.download(&order, preferred_chain.as_deref(), &on_event))
            .await?;
        on_event(&IssueEvent::CertificateIssued {
            url: &download.certificate_url,
        })
        .await;
        Ok(IssuedCertificate {
            chain_pem: download.chain.pem,
            #[cfg(feature = "mtc")]
            properties: download.chain.properties,
            #[cfg(feature = "mtc")]
            optional_alternates: download.optional_alternates,
            private_key: csr.into_private_key(),
            order_url: order.url().clone(),
            certificate_url: download.certificate_url,
            order: order.order().clone(),
        })
    }

    fn check_profile(&self, profile: Option<&str>) -> Result<(), IssueError> {
        let Some(profile) = profile else {
            return Ok(());
        };
        let advertised = &self.client.directory().meta.profiles;
        if advertised.contains_key(profile)
            || self.options.unlisted_profile == UnlistedProfile::Request
        {
            return Ok(());
        }
        Err(IssueError::UnlistedProfile {
            profile: profile.to_owned(),
            advertised: advertised.keys().cloned().collect(),
        })
    }

    async fn create_order<F>(
        &self,
        new_order: NewOrder,
        on_event: &F,
    ) -> Result<OrderFlow<Pending, T>, IssueError>
    where
        F: AsyncFn(&IssueEvent<'_>),
    {
        match self.client.new_order(&new_order).await {
            Err(error)
                if new_order.replaces.is_some()
                    && error
                        .problem()
                        .is_some_and(|problem| problem.kind == AcmeErrorCode::AlreadyReplaced) =>
            {
                on_event(&IssueEvent::ReplacesOmitted {
                    reason: ReplacesOmitted::AlreadyReplaced,
                })
                .await;
                let new_order = NewOrder {
                    replaces: None,
                    ..new_order
                };
                Ok(self.client.new_order(&new_order).await?)
            }
            result => Ok(result?),
        }
    }

    /// Completes every authorization of the order, or stops them all at the first failure.
    async fn authorize<F>(
        &self,
        order: &OrderFlow<Pending, T>,
        deadline: Deadline,
        on_event: &F,
    ) -> Result<(), IssueError>
    where
        F: AsyncFn(&IssueEvent<'_>),
    {
        let run = AuthorizationRun {
            order,
            solvers: &self.solvers,
            options: &self.options,
            deadline,
            abort: watch::Sender::new(false),
            permits: Semaphore::new(
                self.options
                    .max_concurrent_authorizations
                    .get()
                    .min(Semaphore::MAX_PERMITS),
            ),
            on_event,
        };
        let outcomes = join_all(
            order
                .order()
                .authorizations
                .iter()
                .map(|url| run.authorize(url)),
        )
        .await;

        join_all(outcomes.iter().filter_map(|outcome| {
            let subject = outcome.left_pending.as_ref()?;
            Some(run.deactivate(outcome.url, subject))
        }))
        .await;

        let mut failures = outcomes
            .into_iter()
            .filter_map(|outcome| match outcome.result {
                Err(Stop::Failed(error)) => Some(error),
                Ok(()) | Err(Stop::Aborted) => None,
            });
        let Some(first) = failures.next() else {
            return Ok(());
        };
        for other in failures {
            tracing::debug!(error = %other, "another authorization failed as well");
        }
        Err(first)
    }

    /// Polls a pending order until it is ready; the order usually is as soon as its last
    /// authorization is valid.
    async fn await_ready(
        &self,
        mut order: OrderFlow<Pending, T>,
        deadline: Deadline,
    ) -> Result<OrderFlow<Ready, T>, IssueError> {
        let mut delay = PollDelay::new(&self.options);
        loop {
            order = match order.refresh().await? {
                PendingProgress::Ready(order) => return Ok(order),
                PendingProgress::Pending(order) => order,
            };
            deadline.pause(delay.next(order.retry_after())).await?;
        }
    }

    /// Submits the CSR and polls until the certificate is issued.
    async fn finalize(
        &self,
        order: OrderFlow<Ready, T>,
        csr: &Csr,
        deadline: Deadline,
    ) -> Result<OrderFlow<Valid, T>, IssueError> {
        let mut delay = PollDelay::new(&self.options);
        let mut progress = order.finalize(csr).await?;
        loop {
            match progress {
                ProcessingProgress::Valid(order) => return Ok(order),
                ProcessingProgress::Processing(order) => {
                    deadline.pause(delay.next(order.retry_after())).await?;
                    progress = order.refresh().await?;
                }
            }
        }
    }

    /// Downloads the certificate chain, preferring the chain whose topmost certificate was issued
    /// by `preferred`.
    async fn download<F>(
        &self,
        order: &OrderFlow<Valid, T>,
        preferred: Option<&str>,
        on_event: &F,
    ) -> Result<Download, IssueError>
    where
        F: AsyncFn(&IssueEvent<'_>),
    {
        let certificate_url = order
            .certificate_url()
            .cloned()
            .ok_or(CoreError::MissingField {
                field: "certificate",
            })?;
        let default = order.download_chain(&certificate_url).await?;
        #[cfg(feature = "mtc")]
        let optional_alternates = default.optional_alternates.clone();
        let chain = match preferred {
            Some(preferred) => Self::preferred_chain(order, default, preferred, on_event).await,
            None => default,
        };
        Ok(Download {
            chain,
            certificate_url,
            #[cfg(feature = "mtc")]
            optional_alternates,
        })
    }

    /// Returns the first chain whose topmost certificate was issued by `preferred`, trying
    /// `default` before its alternates, or `default` if none matches.
    async fn preferred_chain<F>(
        order: &OrderFlow<Valid, T>,
        default: CertificateChain,
        preferred: &str,
        on_event: &F,
    ) -> CertificateChain
    where
        F: AsyncFn(&IssueEvent<'_>),
    {
        if issued_certificate::top_issuer_common_name(&default.pem).as_deref() == Some(preferred) {
            return default;
        }
        for alternate in &default.alternates {
            match order.download_chain(alternate).await {
                Ok(chain)
                    if issued_certificate::top_issuer_common_name(&chain.pem).as_deref()
                        == Some(preferred) =>
                {
                    return chain;
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, %alternate, "failed to download an alternate chain");
                }
            }
        }
        on_event(&IssueEvent::PreferredChainUnavailable { issuer: preferred }).await;
        default
    }
}

impl<T: HttpTransport> Debug for Issuer<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issuer")
            .field("client", &self.client)
            .field("solvers", &self.solvers)
            .field("options", &self.options)
            .finish()
    }
}

/// The certificate chain that [`Issuer::download`] chose, and where it came from.
struct Download {
    chain: CertificateChain,
    /// URL of the CA's default chain.
    certificate_url: Url,
    /// URLs of the optional alternate chains that the CA linked from its default chain.
    #[cfg(feature = "mtc")]
    optional_alternates: Vec<Url>,
}

/// The end of the time budget of one issuance.
#[derive(Clone, Copy, Debug)]
struct Deadline {
    at: Instant,
    timeout: Duration,
}

impl Deadline {
    fn after(timeout: Duration) -> Self {
        let now = Instant::now();
        Self {
            at: now.checked_add(timeout).unwrap_or_else(|| now + FAR_FUTURE),
            timeout,
        }
    }

    fn expired(self) -> IssueError {
        IssueError::Timeout {
            timeout: self.timeout,
        }
    }

    /// Runs `future`, giving up once the deadline passes.
    async fn run<O>(
        self,
        future: impl Future<Output = Result<O, IssueError>>,
    ) -> Result<O, IssueError> {
        tokio::time::timeout_at(self.at, future)
            .await
            .map_err(|_| self.expired())?
    }

    /// Sleeps for `delay`, failing at once if the sleep would end after the deadline.
    async fn pause(self, delay: Duration) -> Result<(), IssueError> {
        let until = Instant::now()
            .checked_add(delay)
            .filter(|until| *until <= self.at)
            .ok_or_else(|| self.expired())?;
        tokio::time::sleep_until(until).await;
        Ok(())
    }
}

/// Delays between polls: the CA's `Retry-After` when it sends one, otherwise a backoff that
/// doubles from the poll interval up to the maximum.
#[derive(Debug)]
struct PollDelay {
    next: Duration,
    floor: Duration,
    max: Duration,
}

impl PollDelay {
    fn new(options: &IssueOptions) -> Self {
        let floor = options.poll_interval.max(MIN_POLL_DELAY);
        Self {
            next: floor,
            floor,
            max: options.max_poll_interval.max(floor),
        }
    }

    fn next(&mut self, retry_after: Option<RetryAfter>) -> Duration {
        let backoff = self.next;
        self.next = self.next.saturating_mul(2).min(self.max);
        retry_after.map_or(backoff, |retry_after| {
            retry_after
                .delay_from(OffsetDateTime::now_utc())
                .max(self.floor)
        })
    }
}

/// Why an authorization task stopped without a valid authorization.
#[derive(Debug)]
enum Stop {
    /// This authorization failed.
    Failed(IssueError),
    /// Another authorization failed first.
    Aborted,
}

/// Final state of one authorization task.
#[derive(Debug)]
struct Outcome<'run> {
    url: &'run Url,
    result: Result<(), Stop>,
    /// Identifier of the authorization if it was still pending when the task stopped, so that it
    /// should be deactivated.
    left_pending: Option<SubjectId>,
}

/// State shared by the concurrent authorization tasks of one order.
struct AuthorizationRun<'run, T: HttpTransport, F> {
    order: &'run OrderFlow<Pending, T>,
    solvers: &'run SolverSet,
    options: &'run IssueOptions,
    deadline: Deadline,
    /// Set to `true` when an authorization fails, so the others stop early.
    abort: watch::Sender<bool>,
    permits: Semaphore,
    on_event: &'run F,
}

impl<'run, T, F> AuthorizationRun<'run, T, F>
where
    T: HttpTransport,
    F: AsyncFn(&IssueEvent<'_>),
{
    async fn authorize(&self, url: &'run Url) -> Outcome<'run> {
        let mut left_pending = None;
        let result = self.try_authorize(url, &mut left_pending).await;
        if let Err(Stop::Failed(_)) = &result {
            // The order cannot succeed any more.
            self.abort.send_replace(true);
        }
        Outcome {
            url,
            result,
            left_pending,
        }
    }

    async fn try_authorize(
        &self,
        url: &Url,
        left_pending: &mut Option<SubjectId>,
    ) -> Result<(), Stop> {
        let _permit = self
            .interruptible(self.permits.acquire())
            .await?
            .map_err(|_| Stop::Aborted)?;
        let (authorization, _) = self
            .interruptible(self.order.fetch_authorization(url))
            .await?
            .map_err(|source| {
                Stop::Failed(IssueError::AuthorizationFetch {
                    url: url.clone(),
                    source: Box::new(source),
                })
            })?;
        let subject = order_flow::requested_subject(&authorization)
            .unwrap_or_else(|_| authorization.identifier.clone());
        match authorization.status {
            AuthorizationStatus::Valid => {
                (self.on_event)(&IssueEvent::AuthorizationReused { subject: &subject }).await;
                return Ok(());
            }
            AuthorizationStatus::Pending => *left_pending = Some(subject.clone()),
            AuthorizationStatus::Invalid => {
                return Err(Stop::Failed(challenge_failed(subject, &authorization)));
            }
            status => {
                return Err(Stop::Failed(IssueError::AuthorizationUnusable {
                    subject,
                    status,
                }));
            }
        }

        let Some((solver, challenge)) = self.solvers.select(&authorization) else {
            return Err(Stop::Failed(IssueError::NoSolver {
                offered: authorization
                    .challenges
                    .iter()
                    .map(|challenge| challenge.kind.clone())
                    .collect(),
                subject,
            }));
        };
        let context = self
            .order
            .solver_context(&authorization, challenge)
            .map_err(|source| Stop::Failed(request_failed(&subject, source)))?;
        (self.on_event)(&IssueEvent::ChallengeStarted {
            subject: &subject,
            challenge: &challenge.kind,
        })
        .await;
        let lease = self
            .interruptible(solver.present(&context))
            .await?
            .map_err(|source| {
                Stop::Failed(IssueError::Solver {
                    subject: subject.clone(),
                    challenge: challenge.kind.clone(),
                    source: Box::new(source),
                })
            })?;
        let validation = self
            .interruptible(self.validate(url, challenge, &subject))
            .await;
        // Release explicitly even when validation was interrupted, so the resources are gone
        // before the issuer returns.
        if let Err(error) = lease.release().await {
            tracing::warn!(%error, %subject, "challenge resource cleanup failed");
        }
        match validation? {
            Ok(()) => {
                *left_pending = None;
                (self.on_event)(&IssueEvent::AuthorizationValid { subject: &subject }).await;
                Ok(())
            }
            Err(error) => {
                if matches!(
                    error,
                    IssueError::ChallengeFailed { .. } | IssueError::AuthorizationUnusable { .. }
                ) {
                    *left_pending = None;
                }
                Err(Stop::Failed(error))
            }
        }
    }

    /// Asks the CA to validate the challenge, then polls the authorization until the CA decides.
    async fn validate(
        &self,
        url: &Url,
        challenge: &Challenge,
        subject: &SubjectId,
    ) -> Result<(), IssueError> {
        // A challenge that is already processing was answered by an earlier attempt.
        if challenge.status == ChallengeStatus::Pending {
            self.order
                .respond_to_challenge(&challenge.url)
                .await
                .map_err(|source| request_failed(subject, source))?;
        }
        (self.on_event)(&IssueEvent::ChallengeSubmitted {
            subject,
            challenge: &challenge.kind,
        })
        .await;
        let mut delay = PollDelay::new(self.options);
        let mut retry_after = None;
        loop {
            self.deadline.pause(delay.next(retry_after)).await?;
            let (authorization, hint) = self
                .order
                .fetch_authorization(url)
                .await
                .map_err(|source| request_failed(subject, source))?;
            retry_after = hint;
            match authorization.status {
                AuthorizationStatus::Valid => return Ok(()),
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Invalid => {
                    return Err(challenge_failed(subject.clone(), &authorization));
                }
                status => {
                    return Err(IssueError::AuthorizationUnusable {
                        subject: subject.clone(),
                        status,
                    });
                }
            }
        }
    }

    /// Deactivates an authorization left pending by a failed issuance; failures are only logged.
    async fn deactivate(&self, url: &Url, subject: &SubjectId) {
        match tokio::time::timeout(
            DEACTIVATION_TIMEOUT,
            self.order.deactivate_authorization(url),
        )
        .await
        {
            Ok(Ok(_)) => {
                (self.on_event)(&IssueEvent::AuthorizationDeactivated { subject }).await;
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, %subject, "failed to deactivate a pending authorization");
            }
            Err(_) => {
                tracing::warn!(%subject, "deactivating a pending authorization timed out");
            }
        }
    }

    /// Runs `future` until it completes, another authorization fails or the deadline passes.
    async fn interruptible<O>(&self, future: impl Future<Output = O>) -> Result<O, Stop> {
        let mut abort = self.abort.subscribe();
        tokio::select! {
            biased;
            output = future => Ok(output),
            _ = abort.wait_for(|aborted| *aborted) => Err(Stop::Aborted),
            () = tokio::time::sleep_until(self.deadline.at) => {
                Err(Stop::Failed(self.deadline.expired()))
            }
        }
    }
}

/// Builds the error for an invalid authorization from the challenge the CA marked invalid.
fn challenge_failed(subject: SubjectId, authorization: &Authorization) -> IssueError {
    let failed = authorization
        .challenges
        .iter()
        .find(|challenge| challenge.status == ChallengeStatus::Invalid);
    IssueError::ChallengeFailed {
        subject,
        challenge: failed.map(|challenge| challenge.kind.clone()),
        problem: failed
            .and_then(|challenge| challenge.error.clone())
            .map(Box::new),
    }
}

fn request_failed(subject: &SubjectId, source: CoreError) -> IssueError {
    IssueError::Authorization {
        subject: subject.clone(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(poll_interval: Duration, max_poll_interval: Duration) -> IssueOptions {
        IssueOptions {
            poll_interval,
            max_poll_interval,
            ..IssueOptions::default()
        }
    }

    #[test]
    fn poll_delay_doubles_up_to_the_maximum() {
        let mut delay = PollDelay::new(&options(Duration::from_secs(1), Duration::from_secs(10)));
        let delays: Vec<_> = (0..6).map(|_| delay.next(None).as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 10, 10]);
    }

    #[test]
    fn poll_delay_honors_retry_after_but_never_drops_below_the_interval() {
        let mut delay = PollDelay::new(&options(Duration::from_secs(1), Duration::from_secs(10)));
        let retry = |seconds| Some(RetryAfter::Delay(Duration::from_secs(seconds)));
        assert_eq!(delay.next(retry(30)), Duration::from_secs(30));
        assert_eq!(delay.next(retry(0)), Duration::from_secs(1));
    }

    #[test]
    fn zero_intervals_are_raised_to_the_minimum() {
        let mut delay = PollDelay::new(&options(Duration::ZERO, Duration::ZERO));
        assert_eq!(delay.next(None), MIN_POLL_DELAY);
        assert_eq!(delay.next(None), MIN_POLL_DELAY);
    }

    #[tokio::test(start_paused = true)]
    async fn pause_fails_at_once_when_it_would_overrun_the_deadline() {
        let deadline = Deadline::after(Duration::from_secs(5));
        let started = Instant::now();
        assert!(deadline.pause(Duration::from_secs(3)).await.is_ok());
        assert!(matches!(
            deadline.pause(Duration::from_secs(3)).await,
            Err(IssueError::Timeout { timeout }) if timeout == Duration::from_secs(5)
        ));
        assert_eq!(started.elapsed(), Duration::from_secs(3));
    }

    #[test]
    fn huge_timeouts_do_not_overflow() {
        let deadline = Deadline::after(Duration::MAX);
        assert!(deadline.at > Instant::now());
    }
}
