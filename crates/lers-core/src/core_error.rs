use std::error::Error;

use lers_crypto::CryptoError;
use lers_http::HttpError;
use lers_proto::{OrderStatus, ProblemDetails, ProtoError};
use lers_solver::SolverError;
use lers_storage::StorageError;
use thiserror::Error;

use crate::retry_after::RetryAfter;

/// Type-erased error, such as the error returned by a deploy hook.
pub type BoxError = Box<dyn Error + Send + Sync + 'static>;

/// Error returned by the ACME client.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CoreError {
    /// The CA returned RFC 7807 problem details.
    #[error("ACME server returned an error (HTTP {status}): {problem}")]
    Acme {
        /// HTTP status code.
        status: u16,
        /// Problem details.
        problem: Box<ProblemDetails>,
        /// Retry time suggested by the CA.
        retry_after: Option<RetryAfter>,
    },
    /// The CA returned a response that is neither a success nor problem details.
    #[error("ACME server returned an unexpected response (HTTP {status}): {body}")]
    UnexpectedResponse {
        /// HTTP status code.
        status: u16,
        /// Lossily decoded and truncated response body, for diagnostics only.
        body: String,
    },
    /// The response lacks a required header, or the header value is invalid.
    #[error("response is missing a valid `{header}` header")]
    MissingHeader {
        /// Header name.
        header: &'static str,
    },
    /// A header value cannot be parsed.
    #[error("cannot parse `{header}` header value `{value}`")]
    InvalidHeader {
        /// Header name.
        header: &'static str,
        /// Raw value.
        value: String,
    },
    /// The response lacks a required field.
    #[error("response is missing field `{field}`")]
    MissingField {
        /// Field name.
        field: &'static str,
    },
    /// The response body cannot be parsed.
    #[error("cannot parse response body as {expected}")]
    Decode {
        /// Name of the expected object.
        expected: &'static str,
        /// Underlying error.
        #[source]
        source: serde_json::Error,
    },
    /// The certificate chain is not valid UTF-8 text.
    #[error("certificate chain is not valid UTF-8 text")]
    InvalidCertificateChain,
    /// The request body cannot be serialized.
    #[error("failed to serialize request body")]
    Encode(#[source] serde_json::Error),
    /// The HTTP transport failed, or its TLS configuration is invalid.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// The CA requires External Account Binding, but no credentials were provided.
    #[error("CA requires External Account Binding (EAB), but no EAB credentials were provided")]
    ExternalAccountRequired,
    /// The CA directory does not provide this endpoint.
    #[error("CA directory does not provide the `{endpoint}` endpoint")]
    UnsupportedEndpoint {
        /// Endpoint name.
        endpoint: &'static str,
    },
    /// The authorization has no usable challenge of this type.
    #[error("authorization has no usable `{kind}` challenge")]
    ChallengeUnavailable {
        /// Challenge type.
        kind: String,
    },
    /// The order entered the invalid state.
    #[error("order is invalid")]
    OrderInvalid {
        /// Reason given by the CA.
        #[source]
        problem: Option<Box<ProblemDetails>>,
    },
    /// The order status does not match what the typestate expects.
    #[error("order is in the {status:?} state, which does not allow this operation")]
    UnexpectedOrderStatus {
        /// Status returned by the CA.
        status: OrderStatus,
    },
    /// The retry hook aborted the request.
    #[error("retry hook aborted the request")]
    RetryAborted,
    /// An optional alternate chain was rejected: it does not certify the same key and names as
    /// the order's certificate, or a certificate cannot be parsed.
    #[cfg(feature = "mtc")]
    #[error("optional alternate chain rejected: {reason}")]
    AlternateRejected {
        /// Reason for the rejection.
        reason: &'static str,
    },
    /// A cryptographic operation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// A protocol primitive is invalid.
    #[error(transparent)]
    Proto(#[from] ProtoError),
    /// Solving a challenge failed.
    #[error(transparent)]
    Solver(#[from] SolverError),
    /// A storage operation failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl CoreError {
    /// Returns the problem details if the CA returned them.
    #[must_use]
    pub fn problem(&self) -> Option<&ProblemDetails> {
        match self {
            Self::Acme { problem, .. } => Some(problem),
            _ => None,
        }
    }
}
