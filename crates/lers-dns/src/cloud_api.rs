//! Building blocks shared by the providers that manage records through a cloud DNS API.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use http::{Request, Response};
use lers_http::{HttpError, HttpTransport, ReqwestTransport, TransportOptions};
use lers_proto::{Dns01TxtValue, Fqdn};
use tokio::time;

use crate::dns_error::DnsError;

/// A request that fails with a transient error is sent at most this many times.
const MAX_ATTEMPTS: u32 = 3;
/// Wait before the second attempt; it doubles before each later attempt.
const FIRST_RETRY_DELAY: Duration = Duration::from_secs(1);
/// Longest error message from a provider that is kept, in characters.
const MAX_MESSAGE_CHARS: usize = 512;

/// Error of one API call, before it is reported as a [`DnsError`].
///
/// Providers inspect the error code of [`CallError::Api`] to tell a duplicate or missing record,
/// which they treat as success, from a real failure.
#[derive(Debug)]
pub(crate) enum CallError {
    /// The request could not be sent or the response could not be received.
    Transport(HttpError),
    /// The provider answered with an error.
    Api {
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

impl CallError {
    /// Creates an [`CallError::Api`] error, shortening the message.
    pub(crate) fn api(status: u16, code: impl Into<String>, message: &str) -> Self {
        Self::Api {
            status,
            code: code.into(),
            message: shorten(message),
        }
    }

    /// Creates an [`CallError::UnexpectedResponse`] error, shortening the reason.
    pub(crate) fn unexpected(status: u16, reason: &str) -> Self {
        Self::UnexpectedResponse {
            status,
            reason: shorten(reason),
        }
    }

    /// Returns the provider's error code, if the provider answered with an error.
    pub(crate) fn code(&self) -> Option<&str> {
        match self {
            Self::Api { code, .. } => Some(code),
            _ => None,
        }
    }

    /// Whether the error is likely to go away by itself: a failed or timed-out connection, a
    /// rate limit or a server error. A server error counts even when its body is not an API
    /// response, such as the HTML page of a gateway.
    pub(crate) fn is_transient(&self) -> bool {
        match self {
            Self::Transport(error) => matches!(error, HttpError::Transport(_)),
            Self::Api { status, .. } | Self::UnexpectedResponse { status, .. } => {
                *status == 429 || *status >= 500
            }
            Self::InvalidRequest(_) | Self::Dns(_) => false,
        }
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

impl From<http::Error> for CallError {
    fn from(error: http::Error) -> Self {
        Self::InvalidRequest(error)
    }
}

impl From<DnsError> for CallError {
    fn from(error: DnsError) -> Self {
        Self::Dns(error)
    }
}

/// Builds the transport that a provider uses unless the caller supplies one.
pub(crate) fn default_transport(
    provider: &str,
    timeout: Duration,
) -> Result<ReqwestTransport, DnsError> {
    ReqwestTransport::new(&TransportOptions {
        timeout,
        ..TransportOptions::default()
    })
    .map_err(|source| DnsError::Transport {
        provider: provider.to_owned(),
        source: Box::new(source),
    })
}

/// Sends a request.
pub(crate) async fn send(
    transport: &impl HttpTransport,
    request: Request<Vec<u8>>,
) -> Result<Response<Vec<u8>>, CallError> {
    transport.send(request).await.map_err(CallError::Transport)
}

/// Decides whether a failed API call is made again, and waits before it is.
///
/// A call is made at most [`MAX_ATTEMPTS`] times. The wait between attempts starts at one second
/// and doubles. Callers build the request again for each attempt, so that a signed request gets
/// a fresh timestamp.
#[derive(Debug)]
pub(crate) struct Backoff {
    attempts: u32,
    delay: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            attempts: 1,
            delay: FIRST_RETRY_DELAY,
        }
    }
}

impl Backoff {
    /// Waits before the next attempt and returns `Ok(())` if `is_retryable` accepts `error` and
    /// an attempt is left; returns `error` otherwise.
    pub(crate) async fn retry_after(
        &mut self,
        error: CallError,
        is_retryable: impl Fn(&CallError) -> bool,
    ) -> Result<(), CallError> {
        if self.attempts >= MAX_ATTEMPTS || !is_retryable(&error) {
            return Err(error);
        }
        tracing::warn!(?error, delay = ?self.delay, "DNS provider API request failed, retrying");
        drop(error);
        time::sleep(self.delay).await;
        self.delay = self.delay.saturating_mul(2);
        self.attempts += 1;
        Ok(())
    }
}

/// Names that can be the apex of the zone that holds `fqdn`, most specific first: `fqdn` itself
/// and each parent with at least two labels.
pub(crate) fn zone_candidates(fqdn: &Fqdn) -> Vec<Fqdn> {
    let mut candidates = Vec::new();
    let mut name = Some(fqdn.clone());
    while let Some(current) = name {
        let Some(parent) = current.parent() else {
            break;
        };
        candidates.push(current);
        name = Some(parent);
    }
    candidates
}

/// Returns the text of a TXT record without the double quotes around it, if it has them.
pub(crate) fn unquote_txt(content: &str) -> &str {
    content
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(content)
}

/// Returns `true` if `content`, the text of a TXT record as a provider reports it, holds
/// `value`.
pub(crate) fn txt_matches(content: &str, value: &Dns01TxtValue) -> bool {
    unquote_txt(content) == value.as_str()
}

/// Returns the name of `fqdn` relative to `zone`: the host record, or `@` for the apex. Returns
/// `None` if `fqdn` is not in `zone`.
#[cfg(any(feature = "provider-alidns", feature = "provider-dnspod"))]
pub(crate) fn host_record(fqdn: &Fqdn, zone: &Fqdn) -> Option<String> {
    if fqdn == zone {
        return Some("@".to_owned());
    }
    fqdn.as_str()
        .strip_suffix(zone.as_str())?
        .strip_suffix('.')
        .filter(|record| !record.is_empty())
        .map(str::to_owned)
}

/// Checks that an identifier from an API response or from the configuration can go into a URL
/// path as it is.
#[cfg(feature = "provider-cloudflare")]
pub(crate) fn path_segment<'a>(id: &'a str, what: &str) -> Result<&'a str, CallError> {
    if !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Ok(id)
    } else {
        Err(CallError::unexpected(
            200,
            &format!("{what} `{id}` contains characters other than letters, digits, `-` and `_`"),
        ))
    }
}

/// Percent-encodes everything but the unreserved characters of RFC 3986, with uppercase hex
/// digits, as the request signatures of AWS and Alibaba Cloud require.
#[cfg(any(feature = "provider-cloudflare", feature = "provider-alidns"))]
pub(crate) fn percent_encode(value: &str) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
        }
    }
    encoded
}

/// Builds a query string from unencoded pairs: each name and value is percent-encoded, and the
/// pairs are sorted by name and then by value, which is the canonical order of the signature
/// schemes as well.
#[cfg(any(feature = "provider-cloudflare", feature = "provider-alidns"))]
pub(crate) fn query_string(pairs: &[(&str, &str)]) -> String {
    let mut encoded: Vec<(String, String)> = pairs
        .iter()
        .map(|(name, value)| (percent_encode(name), percent_encode(value)))
        .collect();
    encoded.sort();
    encoded
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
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

/// Records that a provider created, so that cleanup can delete them by ID.
///
/// The list APIs of some providers show a new record only after a delay; DNSPod documents about
/// 30 seconds. Remembering the ID returned at creation lets cleanup delete a record that its list
/// does not show yet. Without an entry, for example after a restart, cleanup looks the record up.
#[derive(Debug)]
pub(crate) struct CreatedRecords<R> {
    records: Mutex<HashMap<(Fqdn, Dns01TxtValue), R>>,
}

impl<R> Default for CreatedRecords<R> {
    fn default() -> Self {
        Self {
            records: Mutex::new(HashMap::new()),
        }
    }
}

impl<R> CreatedRecords<R> {
    /// Remembers the record that holds `value` at `fqdn`.
    pub(crate) fn insert(&self, fqdn: &Fqdn, value: &Dns01TxtValue, record: R) {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((fqdn.clone(), value.clone()), record);
    }

    /// Forgets and returns the record that holds `value` at `fqdn`.
    pub(crate) fn take(&self, fqdn: &Fqdn, value: &Dns01TxtValue) -> Option<R> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(fqdn.clone(), value.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fqdn(name: &str) -> Fqdn {
        Fqdn::try_new(name).expect("test FQDN must be valid")
    }

    #[test]
    fn zone_candidates_go_from_the_name_up_to_the_second_level() {
        let names: Vec<String> = zone_candidates(&fqdn("_acme-challenge.www.example.co.uk"))
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            names,
            [
                "_acme-challenge.www.example.co.uk.",
                "www.example.co.uk.",
                "example.co.uk.",
                "co.uk.",
            ]
        );
        assert_eq!(zone_candidates(&fqdn("com")), Vec::<Fqdn>::new());
    }

    #[cfg(any(feature = "provider-cloudflare", feature = "provider-alidns"))]
    #[test]
    fn percent_encoding_keeps_only_unreserved_characters() {
        assert_eq!(
            percent_encode("-._~AZaz09 /*+=&\u{1234}"),
            "-._~AZaz09%20%2F%2A%2B%3D%26%E1%88%B4"
        );
    }

    #[cfg(any(feature = "provider-cloudflare", feature = "provider-alidns"))]
    #[test]
    fn query_strings_are_encoded_and_sorted() {
        assert_eq!(
            query_string(&[("b", "2"), ("a", "x y"), ("a", "1"), ("name.exact", "_a.b")]),
            "a=1&a=x%20y&b=2&name.exact=_a.b"
        );
        assert_eq!(query_string(&[]), "");
    }

    #[test]
    fn txt_values_match_with_or_without_quotes() {
        let value = Dns01TxtValue::try_new("LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0")
            .expect("test value must be valid");
        assert!(txt_matches(&format!("\"{value}\""), &value));
        assert!(txt_matches(value.as_str(), &value));
        assert!(!txt_matches(&value.as_str().to_lowercase(), &value));
        assert_eq!(unquote_txt("\""), "\"");
    }

    #[cfg(any(feature = "provider-alidns", feature = "provider-dnspod"))]
    #[test]
    fn host_records_are_relative_to_the_zone() {
        let zone = fqdn("example.com");
        assert_eq!(
            host_record(&fqdn("_acme-challenge.www.example.com"), &zone).as_deref(),
            Some("_acme-challenge.www")
        );
        assert_eq!(host_record(&zone, &zone).as_deref(), Some("@"));
        assert_eq!(host_record(&fqdn("notexample.com"), &zone), None);
        assert_eq!(host_record(&fqdn("example.org"), &zone), None);
    }

    #[cfg(feature = "provider-cloudflare")]
    #[test]
    fn path_segments_reject_separators() {
        assert!(path_segment("023e105f4ecef8ad9ca31a8372d0c353", "zone ID").is_ok());
        assert!(path_segment("../zones", "zone ID").is_err());
        assert!(path_segment("", "zone ID").is_err());
    }

    #[test]
    fn long_messages_are_shortened_to_one_line() {
        let message = format!("first\nsecond{}", "x".repeat(600));
        let shortened = shorten(&message);
        assert!(shortened.starts_with("first second"));
        assert_eq!(shortened.chars().count(), MAX_MESSAGE_CHARS + 1);
        assert!(shortened.ends_with('…'));
    }

    #[tokio::test(start_paused = true)]
    async fn transient_errors_are_retried_with_a_growing_delay() {
        let started = time::Instant::now();
        let mut backoff = Backoff::default();
        let mut attempts = 1;
        let error = loop {
            let error = CallError::api(503, "Unavailable", "try later");
            match backoff.retry_after(error, CallError::is_transient).await {
                Ok(()) => attempts += 1,
                Err(error) => break error,
            }
        };
        assert!(matches!(error, CallError::Api { status: 503, .. }));
        assert_eq!(attempts, MAX_ATTEMPTS);
        assert_eq!(started.elapsed(), Duration::from_secs(3));

        let error = CallError::api(400, "Invalid", "bad request");
        let result = Backoff::default()
            .retry_after(error, CallError::is_transient)
            .await;
        assert!(result.is_err(), "a client error is not retried");
        assert_eq!(started.elapsed(), Duration::from_secs(3));
    }
}
