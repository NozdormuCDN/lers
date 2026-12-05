use std::error::Error;

use thiserror::Error;

/// Type-erased error of the underlying HTTP client.
pub type BoxError = Box<dyn Error + Send + Sync + 'static>;

/// Errors returned by an [`HttpTransport`](crate::HttpTransport) and by setting one up.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HttpError {
    /// The request could not be sent or the response could not be received, for example because
    /// of a timeout, a refused connection or a DNS failure.
    #[error("HTTP transport failed")]
    Transport(#[source] BoxError),
    /// The response body exceeds the size limit.
    #[error("response body exceeds the {limit}-byte limit")]
    ResponseTooLarge {
        /// Limit in bytes.
        limit: usize,
    },
    /// The proxy cannot be used; see [`Proxy`](crate::Proxy).
    #[error("invalid proxy: {reason}")]
    InvalidProxy {
        /// What is wrong with the proxy.
        reason: &'static str,
    },
    /// The TLS configuration or the trust anchors are invalid.
    #[error(transparent)]
    Tls(#[from] rustls::Error),
}
