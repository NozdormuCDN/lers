//! Errors of the calls to a cloud DNS API, sorted by what they mean for the caller.
//!
//! The types are `pub` only because the vendor traits of the `cloud_vendor` module use them; the
//! crate does not export them.

use lers_http::HttpError;

use crate::dns_error::DnsError;

/// Longest error message from a provider that is kept, in characters.
const MAX_MESSAGE_CHARS: usize = 512;

/// What a failed API call means for the code that made it, whatever the vendor's own error codes
/// are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VendorErrorKind {
    /// The credentials are wrong or expired, or lack a permission.
    Unauthorized,
    /// The record or zone that the call names does not exist. Deleting a record that is gone
    /// counts as success.
    NotFound,
    /// The record exists already, or the records changed since they were read. Creating a record
    /// that exists counts as success.
    Conflict,
    /// The API limits the rate of requests; the call is made again after a while.
    RateLimited,
    /// A failure that is likely to go away by itself, such as a broken connection or a server
    /// error; the call is made again after a while.
    Transient,
    /// Any other failure.
    Permanent,
}

impl VendorErrorKind {
    /// Returns the kind of an error response by its HTTP status alone: the vendors map their own
    /// error codes first, and this for the rest.
    ///
    /// 404 and 409 are permanent here: many APIs answer them for errors other than a missing or
    /// duplicate record, so a vendor maps them to [`NotFound`](Self::NotFound) and
    /// [`Conflict`](Self::Conflict) itself where its API means that.
    pub(crate) fn from_status(status: u16) -> Self {
        match status {
            401 | 403 => Self::Unauthorized,
            429 => Self::RateLimited,
            500.. => Self::Transient,
            _ => Self::Permanent,
        }
    }
}

/// Error of one API call, before it is reported as a [`DnsError`].
#[derive(Debug)]
pub enum VendorError {
    /// The request could not be sent or the response could not be received.
    Transport(HttpError),
    /// The provider answered with an error.
    Api {
        /// What the error means.
        kind: VendorErrorKind,
        /// HTTP status code.
        status: u16,
        /// The provider's error code.
        code: String,
        /// The provider's error message.
        message: String,
    },
    /// The response cannot be used.
    UnexpectedResponse {
        /// HTTP status code.
        status: u16,
        /// What is wrong with the response.
        reason: String,
    },
    /// The request cannot be built, for example because the configured endpoint is not a valid
    /// host name.
    InvalidRequest(http::Error),
    /// Any other error.
    Dns(DnsError),
}

impl VendorError {
    /// Creates a [`VendorError::Api`] error, shortening the message.
    pub(crate) fn api(
        kind: VendorErrorKind,
        status: u16,
        code: impl Into<String>,
        message: &str,
    ) -> Self {
        Self::Api {
            kind,
            status,
            code: code.into(),
            message: shorten(message),
        }
    }

    /// Creates a [`VendorError::UnexpectedResponse`] error, shortening the reason.
    pub(crate) fn unexpected(status: u16, reason: &str) -> Self {
        Self::UnexpectedResponse {
            status,
            reason: shorten(reason),
        }
    }

    /// Creates an error of the provider `provider` that `message` describes, for a failure that
    /// is neither the API's nor the transport's.
    pub(crate) fn provider(provider: &str, message: impl Into<String>) -> Self {
        Self::Dns(DnsError::Provider {
            provider: provider.to_owned(),
            message: message.into(),
        })
    }

    /// Returns what the error means. A failed or timed-out connection is transient, and so is a
    /// server error whose body is not an API response, such as the HTML page of a gateway.
    pub(crate) fn kind(&self) -> VendorErrorKind {
        match self {
            Self::Transport(HttpError::Transport(_)) => VendorErrorKind::Transient,
            Self::Api { kind, .. } => *kind,
            Self::UnexpectedResponse { status, .. } => VendorErrorKind::from_status(*status),
            Self::Transport(_) | Self::InvalidRequest(_) | Self::Dns(_) => {
                VendorErrorKind::Permanent
            }
        }
    }

    /// Whether the call is worth making again: the error is transient or a rate limit.
    pub(crate) fn is_retryable(&self) -> bool {
        matches!(
            self.kind(),
            VendorErrorKind::Transient | VendorErrorKind::RateLimited
        )
    }

    /// Reports the error as a [`DnsError`] of `provider`.
    pub(crate) fn into_dns_error(self, provider: &str) -> DnsError {
        let provider = provider.to_owned();
        match self {
            Self::Transport(source) => DnsError::Transport {
                provider,
                source: Box::new(source),
            },
            Self::Api {
                status,
                code,
                message,
                ..
            } => DnsError::Api {
                provider,
                status,
                message: format!("{code}: {message}"),
            },
            Self::UnexpectedResponse { status, reason } => DnsError::UnexpectedResponse {
                provider,
                status,
                reason,
            },
            Self::InvalidRequest(error) => DnsError::Provider {
                provider,
                message: format!("cannot build the API request: {error}"),
            },
            Self::Dns(error) => error,
        }
    }
}

impl From<http::Error> for VendorError {
    fn from(error: http::Error) -> Self {
        Self::InvalidRequest(error)
    }
}

impl From<DnsError> for VendorError {
    fn from(error: DnsError) -> Self {
        Self::Dns(error)
    }
}

/// Shortens a message from a provider to [`MAX_MESSAGE_CHARS`] characters and replaces control
/// characters, so that it fits on one log line.
fn shorten(message: &str) -> String {
    let mut chars = message.trim().chars();
    let mut shortened: String = chars
        .by_ref()
        .take(MAX_MESSAGE_CHARS)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    if chars.next().is_some() {
        shortened.push('…');
    }
    shortened
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_alone_give_only_the_kinds_that_every_api_shares() {
        let kinds: Vec<VendorErrorKind> = [400, 401, 403, 404, 409, 429, 500, 503]
            .into_iter()
            .map(VendorErrorKind::from_status)
            .collect();
        assert_eq!(
            kinds,
            [
                VendorErrorKind::Permanent,
                VendorErrorKind::Unauthorized,
                VendorErrorKind::Unauthorized,
                VendorErrorKind::Permanent,
                VendorErrorKind::Permanent,
                VendorErrorKind::RateLimited,
                VendorErrorKind::Transient,
                VendorErrorKind::Transient,
            ]
        );
    }

    #[test]
    fn transient_errors_and_rate_limits_are_retryable() {
        let broken = VendorError::Transport(HttpError::Transport("connection reset".into()));
        assert_eq!(broken.kind(), VendorErrorKind::Transient);
        assert!(broken.is_retryable());
        let gateway = VendorError::unexpected(502, "<html>Bad Gateway</html>");
        assert!(gateway.is_retryable());
        let limited = VendorError::api(VendorErrorKind::RateLimited, 400, "Throttling", "slow");
        assert!(limited.is_retryable());
        for kind in [
            VendorErrorKind::Unauthorized,
            VendorErrorKind::NotFound,
            VendorErrorKind::Conflict,
            VendorErrorKind::Permanent,
        ] {
            assert!(!VendorError::api(kind, 400, "Code", "message").is_retryable());
        }
        assert!(!VendorError::unexpected(404, "<html>Not Found</html>").is_retryable());
    }

    #[test]
    fn api_errors_report_the_code_and_message() {
        let error = VendorError::api(VendorErrorKind::Unauthorized, 403, "10000", "Bad token");
        assert_eq!(error.kind(), VendorErrorKind::Unauthorized);
        assert!(matches!(
            error.into_dns_error("cloudflare"),
            DnsError::Api { provider, status: 403, message }
                if provider == "cloudflare" && message == "10000: Bad token"
        ));
    }

    #[test]
    fn long_messages_are_shortened_to_one_line() {
        let message = format!("first\nsecond{}", "x".repeat(600));
        let shortened = shorten(&message);
        assert!(shortened.starts_with("first second"));
        assert_eq!(shortened.chars().count(), MAX_MESSAGE_CHARS + 1);
        assert!(shortened.ends_with('…'));
    }
}
