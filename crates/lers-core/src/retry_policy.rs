use std::time::Duration;

/// Backoff policy for retryable errors such as `badNonce`.
///
/// The delay grows exponentially up to a cap, then equal jitter is applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Maximum number of retries, not counting the initial request.
    pub max_retries: u32,
    /// Base delay before the first retry.
    pub base_delay: Duration,
    /// Upper bound on the delay.
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 5,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(5),
        }
    }
}

impl RetryPolicy {
    /// Returns the delay before retry number `retry`, counting from 0.
    ///
    /// Computes the cap `min(max_delay, base_delay · 2^retry)`; half of it is fixed and the
    /// other half is jittered uniformly by `entropy`. The result always falls in `[cap/2, cap]`,
    /// so a retry never happens immediately, yet concurrent clients are spread out.
    #[must_use]
    pub fn backoff(&self, retry: u32, entropy: u64) -> Duration {
        let capped = self
            .base_delay
            .saturating_mul(2_u32.saturating_pow(retry))
            .min(self.max_delay);
        let floor = capped / 2;
        let spread = u64::try_from(capped.saturating_sub(floor).as_nanos()).unwrap_or(u64::MAX);
        let jitter = match spread.checked_add(1) {
            Some(modulus) => entropy % modulus,
            None => entropy,
        };
        floor.saturating_add(Duration::from_nanos(jitter))
    }

    /// Returns the backoff jittered with the operating system's CSPRNG.
    ///
    /// If the random source fails, this falls back to the fixed half of the delay and merely
    /// loses the staggering effect.
    #[must_use]
    pub fn jittered_backoff(&self, retry: u32) -> Duration {
        let entropy = lers_crypto::secure_random_u64().unwrap_or_default();
        self.backoff(retry, entropy)
    }
}
