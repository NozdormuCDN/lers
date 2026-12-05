use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use lers_dns::{
    ConcurrencyPolicy, DnsError, DynDnsProvider, Propagation, TxtRecordStatus, ZoneLocator,
};
use lers_proto::{ChallengeType, Dns01TxtValue, Fqdn};
use tokio::time::{self, Instant};

use crate::challenge_context::ChallengeContext;
use crate::challenge_lease::ChallengeLease;
use crate::challenge_solver::ChallengeSolver;
use crate::cleanup_action::{Cleanup, CleanupAction};
use crate::cleanup_reaper::CleanupReaper;
use crate::concurrency_limiter::{ConcurrencyLimiter, ConcurrencyPermit};
use crate::solver_error::SolverError;

/// DNS-01 solver that publishes `_acme-challenge` TXT records through [`DynDnsProvider`].
///
/// The concurrency permit is held from setup until cleanup completes: with providers that can
/// store only one TXT record per name, challenges for the same name (such as a bare domain and
/// its wildcard) each go through the full "set up -> validate -> clean up" cycle in turn instead
/// of overwriting each other.
#[derive(Clone, Debug)]
pub struct Dns01Solver {
    provider: DynDnsProvider,
    limiter: ConcurrencyLimiter,
    reaper: CleanupReaper,
    zone_locator: Option<Arc<ZoneLocator>>,
    /// Whether setup waits until every authoritative name server serves the record.
    check_propagation: bool,
}

impl Dns01Solver {
    /// Creates a solver with its own concurrency limiter for this provider.
    #[must_use]
    pub fn new(provider: DynDnsProvider, reaper: CleanupReaper) -> Self {
        Self {
            provider,
            limiter: ConcurrencyLimiter::new(),
            reaper,
            zone_locator: None,
            check_propagation: false,
        }
    }

    /// Shares a concurrency limiter with other solvers.
    ///
    /// This is useful, for example, when several solvers use the same DNS account.
    #[must_use]
    pub fn with_limiter(mut self, limiter: ConcurrencyLimiter) -> Self {
        self.limiter = limiter;
        self
    }

    /// Enables CNAME delegation following and zone apex discovery.
    ///
    /// Without it, records are published directly at `_acme-challenge.<domain>.` and
    /// `KeyedByZone` falls back to global serialization.
    #[must_use]
    pub fn with_zone_locator(mut self, zone_locator: Arc<ZoneLocator>) -> Self {
        self.zone_locator = Some(zone_locator);
        self
    }

    /// Does what [`with_zone_locator`](Self::with_zone_locator) does, and after publishing each
    /// record, waits until every authoritative name server of its zone serves it.
    ///
    /// The CA may ask any of these name servers, so asking it to validate earlier can make the
    /// challenge fail. The solver asks them every `polling_interval` of the provider's
    /// [`Propagation`] settings, until `timeout` has passed; the first check always runs to its
    /// end. If the record does not reach every name server in time, setup fails with
    /// [`SolverError::PropagationTimeout`] and the record is cleaned up.
    #[must_use]
    pub fn with_propagation_check(mut self, zone_locator: Arc<ZoneLocator>) -> Self {
        self.zone_locator = Some(zone_locator);
        self.check_propagation = true;
        self
    }

    /// Returns the underlying DNS provider.
    #[must_use]
    pub fn provider(&self) -> &DynDnsProvider {
        &self.provider
    }

    /// Returns the name that actually hosts the record and the (optional) zone apex.
    async fn locate(&self, record: Fqdn) -> Result<(Fqdn, Option<Fqdn>), SolverError> {
        let Some(locator) = &self.zone_locator else {
            return Ok((record, None));
        };
        let record = locator.follow_cname(&record).await?;
        if self.provider.concurrency_policy() != ConcurrencyPolicy::KeyedByZone {
            return Ok((record, None));
        }
        match locator.find_zone_apex(&record).await {
            Ok(zone) => Ok((record, Some(zone))),
            Err(error) => {
                tracing::warn!(%error, %record, "zone apex lookup failed, serializing globally");
                Ok((record, None))
            }
        }
    }
}

impl ChallengeSolver for Dns01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Dns01
    }

    async fn present(&self, challenge: &ChallengeContext) -> Result<ChallengeLease, SolverError> {
        let Some(name) = challenge.subject().as_dns() else {
            return Err(SolverError::UnsupportedSubject {
                challenge: "dns-01",
                subject: challenge.subject().to_string(),
            });
        };
        let (record, zone) = self.locate(name.acme_challenge_fqdn()?).await?;
        let value = challenge.dns01_txt_value();
        let permit = self
            .limiter
            .acquire(self.provider.concurrency_policy(), zone.as_ref())
            .await;
        // Create the lease before calling the provider: if the call is canceled midway, the
        // record may already be live and still needs cleaning up.
        let lease = ChallengeLease::new(
            CleanupAction::new(TxtRecordCleanup {
                provider: self.provider.clone(),
                record: record.clone(),
                value: value.clone(),
                permit,
            }),
            self.reaper.clone(),
        );
        if let Err(error) = self.provider.present(&record, &value).await {
            // Partial state may have been written; let the background reaper clean it up.
            drop(lease);
            return Err(error.into());
        }
        if self.check_propagation
            && let Some(locator) = &self.zone_locator
        {
            let check = || locator.check_txt_record(&record, &value);
            if let Err(error) =
                wait_until_propagated(&record, self.provider.propagation(), check).await
            {
                // The CA could miss the record; let the background reaper clean it up.
                drop(lease);
                return Err(error);
            }
        }
        Ok(lease)
    }
}

/// Runs `check` every polling interval of `propagation` until it reports the record as
/// propagated, for at most the propagation timeout. The first check always runs to its end.
async fn wait_until_propagated<F, Fut>(
    record: &Fqdn,
    propagation: Propagation,
    mut check: F,
) -> Result<(), SolverError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<TxtRecordStatus, DnsError>>,
{
    let started = Instant::now();
    let mut reason = match check().await {
        Ok(TxtRecordStatus::Propagated) => return Ok(()),
        Ok(status) => status.to_string(),
        Err(error) => error.to_string(),
    };
    tracing::info!(
        %record,
        %reason,
        timeout = ?propagation.timeout,
        "waiting until every authoritative name server serves the record"
    );
    let polls = async {
        loop {
            time::sleep(propagation.polling_interval).await;
            reason = match check().await {
                Ok(TxtRecordStatus::Propagated) => return,
                Ok(status) => status.to_string(),
                Err(error) => error.to_string(),
            };
            tracing::debug!(%record, %reason, "the record has not propagated yet");
        }
    };
    let remaining = propagation.timeout.saturating_sub(started.elapsed());
    let outcome = time::timeout(remaining, polls).await;
    match outcome {
        Ok(()) => {
            tracing::debug!(%record, "every authoritative name server serves the record");
            Ok(())
        }
        Err(_) => Err(SolverError::PropagationTimeout {
            record: record.to_string(),
            timeout: propagation.timeout,
            reason,
        }),
    }
}

struct TxtRecordCleanup {
    provider: DynDnsProvider,
    record: Fqdn,
    value: Dns01TxtValue,
    permit: ConcurrencyPermit,
}

impl Cleanup for TxtRecordCleanup {
    async fn cleanup(self) -> Result<(), SolverError> {
        let Self {
            provider,
            record,
            value,
            permit,
        } = self;
        let result = provider.cleanup(&record, &value).await;
        // Release the concurrency permit only after cleanup completes.
        drop(permit);
        result.map_err(SolverError::from)
    }
}

impl Debug for TxtRecordCleanup {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxtRecordCleanup")
            .field("provider", &self.provider.name())
            .field("record", &self.record.as_str())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::future;
    use std::time::Duration;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    /// Nine seconds, so that the timeout never coincides with a poll.
    const PROPAGATION: Propagation = Propagation {
        timeout: Duration::from_secs(9),
        polling_interval: Duration::from_secs(2),
        ttl: 120,
    };

    fn record() -> Result<Fqdn, DnsError> {
        Ok(Fqdn::try_new("_acme-challenge.example.com.")?)
    }

    fn pending() -> Result<TxtRecordStatus, DnsError> {
        Ok(TxtRecordStatus::Pending {
            nameserver: Fqdn::try_new("ns1.example.com.")?,
            values: Vec::new(),
        })
    }

    fn refused() -> DnsError {
        DnsError::Resolve {
            name: "example.com.".to_owned(),
            message: "refused".to_owned(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn waits_a_polling_interval_between_checks() -> TestResult {
        let mut outcomes = vec![pending(), Err(refused()), Ok(TxtRecordStatus::Propagated)];
        outcomes.reverse();
        let started = Instant::now();
        wait_until_propagated(&record()?, PROPAGATION, || {
            future::ready(outcomes.pop().unwrap_or_else(|| Err(refused())))
        })
        .await?;
        assert!(outcomes.is_empty(), "the third check finds the record");
        assert_eq!(started.elapsed(), Duration::from_secs(4));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_at_the_timeout_with_the_last_reason() -> TestResult {
        let started = Instant::now();
        let mut checks = 0;
        let error = wait_until_propagated(&record()?, PROPAGATION, || {
            checks += 1;
            future::ready(if checks < 3 {
                pending()
            } else {
                Err(refused())
            })
        })
        .await
        .expect_err("the record never propagates");
        assert_eq!(checks, 5, "checks at 0, 2, 4, 6 and 8 seconds");
        assert_eq!(started.elapsed(), PROPAGATION.timeout);
        assert_eq!(
            error.to_string(),
            "TXT record `_acme-challenge.example.com.` did not reach every authoritative name \
             server within 9s: failed to resolve `example.com.`: refused"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_check_runs_to_its_end_and_later_ones_stop_at_the_timeout() -> TestResult {
        let slow = Duration::from_secs(20);
        let started = Instant::now();
        wait_until_propagated(&record()?, PROPAGATION, || async move {
            time::sleep(slow).await;
            Ok(TxtRecordStatus::Propagated)
        })
        .await?;
        assert_eq!(started.elapsed(), slow);

        let started = Instant::now();
        let mut checks = 0;
        let error = wait_until_propagated(&record()?, PROPAGATION, || {
            checks += 1;
            let first = checks == 1;
            async move {
                if first {
                    return pending();
                }
                time::sleep(slow).await;
                Ok(TxtRecordStatus::Propagated)
            }
        })
        .await
        .expect_err("the second check outlasts the timeout");
        assert_eq!(started.elapsed(), PROPAGATION.timeout);
        assert!(
            matches!(&error, SolverError::PropagationTimeout { reason, .. }
                if reason == "name server `ns1.example.com.` serves no TXT record at the name"),
            "{error}"
        );
        Ok(())
    }
}
