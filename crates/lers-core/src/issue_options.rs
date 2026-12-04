use std::num::NonZeroUsize;
use std::time::Duration;

const DEFAULT_TIMEOUT: Duration = Duration::from_mins(15);
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_MAX_POLL_INTERVAL: Duration = Duration::from_secs(10);
const DEFAULT_CONCURRENT_AUTHORIZATIONS: NonZeroUsize = NonZeroUsize::new(8).unwrap();

/// What [`Issuer`](crate::Issuer) does when the requested profile is not in the CA's directory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnlistedProfile {
    /// Fail before creating an order (the default): draft-ietf-acme-profiles says clients SHOULD
    /// NOT request a profile the CA does not advertise.
    #[default]
    Refuse,
    /// Request it anyway, for a profile name agreed with the CA out of band.
    Request,
}

/// Tuning for [`Issuer`](crate::Issuer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssueOptions {
    /// Upper bound on one issuance, from creating the order to downloading the certificate.
    ///
    /// After a failure, releasing challenge leases and deactivating authorizations can take a
    /// little longer than this.
    pub timeout: Duration,
    /// Delay before the first poll of an authorization or order; without a `Retry-After` from the
    /// CA it doubles after every poll, up to `max_poll_interval`. It is also the shortest delay
    /// used when the CA does send `Retry-After`.
    pub poll_interval: Duration,
    /// Longest delay between two polls when the CA sends no `Retry-After`.
    pub max_poll_interval: Duration,
    /// Maximum number of authorizations validated at the same time.
    ///
    /// DNS-01 solvers may serialize further according to their provider's
    /// [`ConcurrencyPolicy`](lers_solver::ConcurrencyPolicy).
    pub max_concurrent_authorizations: NonZeroUsize,
    /// What to do when the requested profile is not in the CA's directory.
    pub unlisted_profile: UnlistedProfile,
}

impl Default for IssueOptions {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_poll_interval: DEFAULT_MAX_POLL_INTERVAL,
            max_concurrent_authorizations: DEFAULT_CONCURRENT_AUTHORIZATIONS,
            unlisted_profile: UnlistedProfile::Refuse,
        }
    }
}
