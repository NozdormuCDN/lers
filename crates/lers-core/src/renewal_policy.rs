use lers_proto::{RenewalInfo, SuggestedWindow};
use lers_storage::CertMetadata;
use time::{Duration, OffsetDateTime};

/// Whether to consult the ARI suggested window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AriUsage {
    /// The ARI window takes precedence whenever one is available.
    #[default]
    Prefer,
    /// Only the local threshold is used.
    Ignore,
}

/// Renewal decision policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenewalPolicy {
    /// Remaining-validity percentage that triggers renewal when no ARI window is usable.
    ///
    /// Renewal is due once the remaining validity drops below this percentage of the total
    /// validity period. Defaults to 33.
    pub remaining_percent: u8,
    /// Explicit renewal lead time before expiry; takes precedence over the percentage when set.
    ///
    /// A lead time that is not shorter than a certificate's lifetime would make the certificate
    /// due as soon as it is issued, so the percentage applies to such a certificate instead; see
    /// [`ignores_renew_before`](Self::ignores_renew_before).
    pub renew_before: Option<Duration>,
    /// Whether to consult ARI.
    pub ari: AriUsage,
}

impl Default for RenewalPolicy {
    fn default() -> Self {
        Self {
            remaining_percent: 33,
            renew_before: None,
            ari: AriUsage::Prefer,
        }
    }
}

/// Outcome of a renewal decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RenewalDecision {
    /// Renew immediately.
    RenewNow {
        /// Reason for the decision.
        reason: RenewalReason,
    },
    /// Do not renew yet; renew after `at`.
    RenewAt {
        /// Scheduled renewal time.
        at: OffsetDateTime,
        /// Reason for the decision.
        reason: RenewalReason,
    },
}

/// Reason behind a renewal decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RenewalReason {
    /// The certificate has expired.
    Expired,
    /// The CA's ARI suggested window.
    AriWindow,
    /// The local threshold.
    Threshold,
    /// The certificate lacks an identifier that its [`CertificateSpec`](crate::CertificateSpec)
    /// requests, usually because the identifier was added to the configuration. Only a
    /// [`Renewer`](crate::Renewer) gives this reason.
    SubjectsChanged,
}

impl RenewalPolicy {
    /// Decides whether renewal is needed.
    ///
    /// With an ARI window, picks a renewal time uniformly within it per RFC 9773 §4.2, with
    /// `entropy` determining the exact point so that large numbers of clients spread out their
    /// requests; an invalid window (one that does not end after it starts) falls back to the
    /// local threshold.
    #[must_use]
    pub fn decide(
        &self,
        metadata: &CertMetadata,
        renewal_info: Option<&RenewalInfo>,
        now: OffsetDateTime,
        entropy: u64,
    ) -> RenewalDecision {
        if metadata.not_after <= now {
            return RenewalDecision::RenewNow {
                reason: RenewalReason::Expired,
            };
        }
        if self.ari == AriUsage::Prefer
            && let Some(info) = renewal_info
            && let Some(at) = pick_in_window(&info.suggested_window, entropy)
        {
            return schedule(at, now, RenewalReason::AriWindow);
        }
        let lead = match self.renew_before {
            Some(lead) if !self.ignores_renew_before(metadata) => lead,
            _ => metadata.lifetime() * i32::from(self.remaining_percent.min(100)) / 100,
        };
        schedule(metadata.not_after - lead, now, RenewalReason::Threshold)
    }

    /// Returns whether [`renew_before`](Self::renew_before) is set but not shorter than the
    /// certificate's lifetime, so that [`decide`](Self::decide) follows
    /// [`remaining_percent`](Self::remaining_percent) for the certificate instead.
    #[must_use]
    pub fn ignores_renew_before(&self, metadata: &CertMetadata) -> bool {
        self.renew_before
            .is_some_and(|lead| lead >= metadata.lifetime())
    }
}

fn schedule(at: OffsetDateTime, now: OffsetDateTime, reason: RenewalReason) -> RenewalDecision {
    if at <= now {
        RenewalDecision::RenewNow { reason }
    } else {
        RenewalDecision::RenewAt { at, reason }
    }
}

fn pick_in_window(window: &SuggestedWindow, entropy: u64) -> Option<OffsetDateTime> {
    let span = window.end - window.start;
    if !span.is_positive() {
        return None;
    }
    let span_nanos = u64::try_from(span.whole_nanoseconds()).ok()?;
    let offset = entropy.checked_rem(span_nanos).unwrap_or(0);
    Some(window.start + Duration::nanoseconds(i64::try_from(offset).ok()?))
}
