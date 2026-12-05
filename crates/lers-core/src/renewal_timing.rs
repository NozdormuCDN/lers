//! Timing rules of [`Renewer`](crate::Renewer): how often to fetch ARI (RFC 9773 §4.3), how
//! long to wait after failed renewal attempts and, with the `mtc` feature, when to ask again for
//! an optional alternate chain.

use std::time::Duration;

use lers_http::HttpError;
use time::OffsetDateTime;

use crate::core_error::CoreError;
use crate::retry_after::RetryAfter;

/// Shortest interval between two ARI fetches (RFC 9773 §4.3.2).
const MIN_RENEWAL_INFO_INTERVAL: Duration = Duration::from_mins(1);
/// Longest interval between two ARI fetches (RFC 9773 §4.3.2).
const MAX_RENEWAL_INFO_INTERVAL: Duration = Duration::from_hours(24);
/// Interval after a long-term ARI error, such as a response without `Retry-After`
/// (RFC 9773 §4.3.3).
pub(crate) const LONG_TERM_RENEWAL_INFO_INTERVAL: Duration = Duration::from_hours(6);
/// Delay after the first temporary ARI error; it doubles with every further one.
const FIRST_RENEWAL_INFO_RETRY: Duration = Duration::from_mins(1);
/// Temporary ARI errors retried with backoff before they count as a long-term error.
const TEMPORARY_RENEWAL_INFO_RETRIES: u32 = 4;
/// Delay after the first failed renewal attempt; it doubles with every further failure.
pub(crate) const FIRST_FAILURE_BACKOFF: Duration = Duration::from_mins(5);
/// Longest delay between two failed renewal attempts.
const MAX_FAILURE_BACKOFF: Duration = Duration::from_hours(6);
/// Interval before asking again for an optional alternate chain that the CA does not have ready,
/// when it sends no `Retry-After`.
#[cfg(feature = "mtc")]
const DEFAULT_ALTERNATE_INTERVAL: Duration = Duration::from_mins(15);

/// Returns how long to wait before fetching ARI again after a usable response: as long as the
/// CA's `Retry-After` says, kept between one minute and one day, or six hours without it.
pub(crate) fn renewal_info_interval(
    retry_after: Option<RetryAfter>,
    now: OffsetDateTime,
) -> Duration {
    retry_after.map_or(LONG_TERM_RENEWAL_INFO_INTERVAL, |retry_after| {
        clamp_renewal_info_interval(retry_after.delay_from(now))
    })
}

/// Returns how long to wait before fetching ARI again after the `failures`-th consecutive
/// failure.
///
/// Temporary errors are retried after 1, 2, 4 and 8 minutes; after that, and after any
/// long-term error, the next fetch waits six hours. A `Retry-After` sent with the error can only
/// lengthen the wait.
pub(crate) fn renewal_info_retry(
    error: &CoreError,
    failures: u32,
    now: OffsetDateTime,
) -> Duration {
    let delay = if is_temporary(error) && failures <= TEMPORARY_RENEWAL_INFO_RETRIES {
        FIRST_RENEWAL_INFO_RETRY.saturating_mul(1 << failures.saturating_sub(1))
    } else {
        LONG_TERM_RENEWAL_INFO_INTERVAL
    };
    match error {
        CoreError::Acme {
            retry_after: Some(retry_after),
            ..
        } => delay.max(clamp_renewal_info_interval(retry_after.delay_from(now))),
        _ => delay,
    }
}

/// Returns how long to wait after the `failures`-th consecutive failed renewal attempt: five
/// minutes, doubling up to six hours. `entropy` adds up to a tenth of the delay, so that many
/// certificates that failed together do not retry together.
pub(crate) fn failure_backoff(failures: u32, entropy: u64) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    let delay = FIRST_FAILURE_BACKOFF
        .saturating_mul(1 << doublings)
        .min(MAX_FAILURE_BACKOFF);
    let spread = u64::try_from(delay.as_millis() / 10)
        .unwrap_or(u64::MAX)
        .max(1);
    delay + Duration::from_millis(entropy % spread)
}

/// Returns how long to wait before asking again for an optional alternate chain that the CA does
/// not have ready yet (draft-ietf-plants-merkle-tree-certs-09 §9.1): as long as the CA's
/// `Retry-After` says, kept within the bounds of ARI polling, between one minute and one day, or
/// 15 minutes without it.
#[cfg(feature = "mtc")]
pub(crate) fn alternate_interval(retry_after: Option<RetryAfter>, now: OffsetDateTime) -> Duration {
    retry_after.map_or(DEFAULT_ALTERNATE_INTERVAL, |retry_after| {
        clamp_renewal_info_interval(retry_after.delay_from(now))
    })
}

/// Returns how long to wait before downloading an optional alternate chain again after the
/// `failures`-th consecutive failure. A download fails in the same ways as an ARI fetch, so it
/// backs off in the same way; see [`renewal_info_retry`].
#[cfg(feature = "mtc")]
pub(crate) fn alternate_retry(error: &CoreError, failures: u32, now: OffsetDateTime) -> Duration {
    renewal_info_retry(error, failures, now)
}

fn clamp_renewal_info_interval(delay: Duration) -> Duration {
    delay.clamp(MIN_RENEWAL_INFO_INTERVAL, MAX_RENEWAL_INFO_INTERVAL)
}

/// Whether an ARI error is temporary in the sense of RFC 9773 §4.3.3: a server error, or a
/// transport failure such as a timeout. Transport failures also include refused connections and
/// DNS failures, which the RFC counts as long-term; they only get the few quick retries more.
fn is_temporary(error: &CoreError) -> bool {
    match error {
        CoreError::Acme { status, .. } | CoreError::UnexpectedResponse { status, .. } => {
            *status >= 500
        }
        CoreError::Http(HttpError::Transport(_)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use lers_proto::ProblemDetails;
    use serde_json::json;

    use super::*;

    const MINUTE: Duration = Duration::from_mins(1);
    const HOUR: Duration = Duration::from_hours(1);

    fn acme_error(status: u16, retry_after: Option<RetryAfter>) -> CoreError {
        let problem: ProblemDetails = serde_json::from_value(json!({
            "type": "urn:ietf:params:acme:error:serverInternal",
            "status": status,
        }))
        .unwrap();
        CoreError::Acme {
            status,
            problem: Box::new(problem),
            retry_after,
        }
    }

    #[test]
    fn renewal_info_follows_retry_after_within_limits() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let delay = |seconds| Some(RetryAfter::Delay(Duration::from_secs(seconds)));
        assert_eq!(renewal_info_interval(delay(21_600), now), 6 * HOUR);
        assert_eq!(renewal_info_interval(delay(5), now), MINUTE);
        assert_eq!(renewal_info_interval(delay(3 * 86_400), now), 24 * HOUR);
        assert_eq!(
            renewal_info_interval(Some(RetryAfter::At(now - time::Duration::hours(1))), now),
            MINUTE,
            "a time in the past is treated as the shortest interval"
        );
        assert_eq!(
            renewal_info_interval(None, now),
            6 * HOUR,
            "a missing Retry-After is a long-term error"
        );
    }

    #[test]
    fn temporary_renewal_info_errors_back_off_before_waiting_six_hours() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let timeout = CoreError::Http(HttpError::Transport("timed out".into()));
        let delays: Vec<Duration> = (1..=5)
            .map(|failures| renewal_info_retry(&timeout, failures, now))
            .collect();
        assert_eq!(
            delays,
            [MINUTE, 2 * MINUTE, 4 * MINUTE, 8 * MINUTE, 6 * HOUR]
        );
        assert_eq!(renewal_info_retry(&acme_error(503, None), 1, now), MINUTE);
        assert_eq!(
            renewal_info_retry(&acme_error(404, None), 1, now),
            6 * HOUR,
            "client errors are long-term"
        );
        let slow_down = Some(RetryAfter::Delay(2 * HOUR));
        assert_eq!(
            renewal_info_retry(&acme_error(503, slow_down), 1, now),
            2 * HOUR
        );
    }

    #[cfg(feature = "mtc")]
    #[test]
    fn pending_alternates_follow_retry_after_within_limits() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let delay = |seconds| Some(RetryAfter::Delay(Duration::from_secs(seconds)));
        assert_eq!(alternate_interval(delay(3600), now), HOUR);
        assert_eq!(alternate_interval(delay(0), now), MINUTE);
        assert_eq!(alternate_interval(delay(3 * 86_400), now), 24 * HOUR);
        assert_eq!(alternate_interval(None, now), 15 * MINUTE);
        let timeout = CoreError::Http(HttpError::Transport("timed out".into()));
        assert_eq!(alternate_retry(&timeout, 2, now), 2 * MINUTE);
        assert_eq!(
            alternate_retry(&acme_error(404, None), 1, now),
            6 * HOUR,
            "the CA does not know the chain"
        );
    }

    #[test]
    fn failed_attempts_back_off_exponentially_up_to_six_hours() {
        let base: Vec<Duration> = (1..=8)
            .map(|failures| failure_backoff(failures, 0))
            .collect();
        assert_eq!(
            base,
            [5, 10, 20, 40, 80, 160, 320, 360].map(|minutes| minutes * MINUTE)
        );
        assert_eq!(failure_backoff(u32::MAX, 0), 6 * HOUR);
        for entropy in [1, 29_999, 30_000, u64::MAX] {
            let delay = failure_backoff(1, entropy);
            assert!(
                (5 * MINUTE..5 * MINUTE + 30 * Duration::from_secs(1)).contains(&delay),
                "{delay:?}"
            );
        }
    }
}
