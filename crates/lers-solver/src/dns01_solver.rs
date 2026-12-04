use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use lers_dns::{ConcurrencyPolicy, DynDnsProvider, ZoneLocator};
use lers_proto::{ChallengeType, Dns01TxtValue, Fqdn};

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
        match self.provider.present(&record, &value).await {
            Ok(()) => Ok(lease),
            Err(error) => {
                // Partial state may have been written; let the background reaper clean it up.
                drop(lease);
                Err(error.into())
            }
        }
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
