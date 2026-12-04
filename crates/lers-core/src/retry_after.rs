use std::str::FromStr;
use std::time::Duration;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;

use crate::core_error::CoreError;

/// `Retry-After` header (RFC 9110 §10.2.3): a delay in seconds or an HTTP date.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryAfter {
    /// Relative delay.
    Delay(Duration),
    /// Absolute time.
    At(OffsetDateTime),
}

impl RetryAfter {
    /// Returns how long to wait from `now`, or zero if the time has already passed.
    #[must_use]
    pub fn delay_from(&self, now: OffsetDateTime) -> Duration {
        match *self {
            Self::Delay(delay) => delay,
            Self::At(at) => Duration::try_from(at - now).unwrap_or(Duration::ZERO),
        }
    }
}

impl FromStr for RetryAfter {
    type Err = CoreError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        if let Ok(seconds) = value.parse::<u64>() {
            return Ok(Self::Delay(Duration::from_secs(seconds)));
        }
        OffsetDateTime::parse(value, &Rfc2822)
            .map(Self::At)
            .map_err(|_| CoreError::InvalidHeader {
                header: "Retry-After",
                value: value.to_owned(),
            })
    }
}
