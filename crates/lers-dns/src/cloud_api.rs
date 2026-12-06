//! Building blocks shared by the providers that manage records through a cloud DNS API.

use std::time::Duration;

use http::{HeaderValue, Request, Response};
use lers_http::{HttpTransport, ReqwestTransport, TransportOptions};
use lers_proto::{Dns01TxtValue, Fqdn};
use tokio::time;

use crate::dns_error::DnsError;
use crate::provider_options::ProviderOptions;
use crate::vendor_error::VendorError;

/// A request that fails with a transient error is sent at most this many times.
const MAX_ATTEMPTS: u32 = 3;
/// Wait before the second attempt; it doubles before each later attempt.
const FIRST_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Builds the transport that a provider uses unless the caller supplies one, which goes through
/// the proxy of `options` if it names one.
pub(crate) fn default_transport(
    provider: &str,
    timeout: Duration,
    options: &ProviderOptions,
) -> Result<ReqwestTransport, DnsError> {
    ReqwestTransport::new(&TransportOptions {
        timeout,
        proxy: options.proxy.clone(),
        ..TransportOptions::default()
    })
    .map_err(|source| DnsError::Transport {
        provider: provider.to_owned(),
        source: Box::new(source),
    })
}

/// Sends the request that `request` builds through `transport`, and returns what `parse` makes
/// of the response.
///
/// A call that fails with a transient error or a rate limit is made again, up to
/// [`MAX_ATTEMPTS`] times in all, after a [`Backoff`] wait. `request` builds the request again for
/// each attempt, so that a signed request gets a fresh timestamp.
pub(crate) async fn call<R>(
    transport: &impl HttpTransport,
    request: impl Fn() -> Result<Request<Vec<u8>>, VendorError>,
    parse: impl Fn(&Response<Vec<u8>>) -> Result<R, VendorError>,
) -> Result<R, VendorError> {
    let mut backoff = Backoff::default();
    loop {
        let response = transport
            .send(request()?)
            .await
            .map_err(VendorError::Transport);
        match response.and_then(|response| parse(&response)) {
            Err(error) => {
                backoff
                    .retry_after(error, VendorError::is_retryable)
                    .await?;
            }
            result => return result,
        }
    }
}

/// Returns `value` as a header value that is marked sensitive, so that it is never logged, as
/// credentials and signatures must be.
pub(crate) fn sensitive_header(value: &str) -> Result<HeaderValue, VendorError> {
    let mut header = HeaderValue::from_str(value).map_err(http::Error::from)?;
    header.set_sensitive(true);
    Ok(header)
}

/// Encodes the JSON body of a request of the provider `kind`.
#[cfg(feature = "_json")]
pub(crate) fn json_body(kind: &str, body: &impl serde::Serialize) -> Result<Vec<u8>, VendorError> {
    serde_json::to_vec(body).map_err(|error| {
        VendorError::provider(kind, format!("cannot encode the request body: {error}"))
    })
}

/// Decides whether a failed API call is made again, and waits before it is.
///
/// A call is made at most [`MAX_ATTEMPTS`] times. The wait between attempts starts at one second
/// and doubles.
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
        error: VendorError,
        is_retryable: impl Fn(&VendorError) -> bool,
    ) -> Result<(), VendorError> {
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

/// Checks that an identifier from an API response or from the configuration can go into a URL
/// path as it is.
#[cfg(feature = "_url-path")]
pub(crate) fn path_segment<'a>(id: &'a str, what: &str) -> Result<&'a str, VendorError> {
    if !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Ok(id)
    } else {
        Err(VendorError::unexpected(
            200,
            &format!("{what} `{id}` contains characters other than letters, digits, `-` and `_`"),
        ))
    }
}

/// Percent-encodes everything but the unreserved characters of RFC 3986, with uppercase hex
/// digits, as the request signatures of AWS and Alibaba Cloud require.
#[cfg(feature = "_url-encoding")]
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
#[cfg(feature = "_url-encoding")]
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vendor_error::VendorErrorKind;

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

    #[cfg(feature = "_url-encoding")]
    #[test]
    fn percent_encoding_keeps_only_unreserved_characters() {
        assert_eq!(
            percent_encode("-._~AZaz09 /*+=&\u{1234}"),
            "-._~AZaz09%20%2F%2A%2B%3D%26%E1%88%B4"
        );
    }

    #[cfg(feature = "_url-encoding")]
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

    #[cfg(feature = "_url-path")]
    #[test]
    fn path_segments_reject_separators() {
        assert!(path_segment("023e105f4ecef8ad9ca31a8372d0c353", "zone ID").is_ok());
        assert!(path_segment("../zones", "zone ID").is_err());
        assert!(path_segment("", "zone ID").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn transient_errors_are_retried_with_a_growing_delay() {
        let started = time::Instant::now();
        let mut backoff = Backoff::default();
        let mut attempts = 1;
        let error = loop {
            let error = VendorError::api(VendorErrorKind::Transient, 503, "Unavailable", "later");
            match backoff.retry_after(error, VendorError::is_retryable).await {
                Ok(()) => attempts += 1,
                Err(error) => break error,
            }
        };
        assert!(matches!(error, VendorError::Api { status: 503, .. }));
        assert_eq!(attempts, MAX_ATTEMPTS);
        assert_eq!(started.elapsed(), Duration::from_secs(3));

        let error = VendorError::api(VendorErrorKind::Permanent, 400, "Invalid", "bad request");
        let result = Backoff::default()
            .retry_after(error, VendorError::is_retryable)
            .await;
        assert!(result.is_err(), "a client error is not retried");
        assert_eq!(started.elapsed(), Duration::from_secs(3));
    }
}
