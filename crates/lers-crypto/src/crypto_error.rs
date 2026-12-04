use lers_proto::ProtoError;
use thiserror::Error;

use crate::key_algorithm::KeyAlgorithm;

/// Error returned when a cryptographic operation fails.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// Key generation failed.
    #[error("failed to generate {algorithm} key")]
    KeyGeneration {
        /// The requested key algorithm.
        algorithm: KeyAlgorithm,
    },
    /// The private key format or algorithm is not supported.
    #[error("unsupported private key: {reason}")]
    UnsupportedKey {
        /// Why the key was rejected.
        reason: &'static str,
    },
    /// PEM text cannot be parsed.
    #[error("failed to parse PEM: {reason}")]
    InvalidPem {
        /// Why parsing failed.
        reason: &'static str,
    },
    /// The signing operation failed.
    #[error("signing failed")]
    Signing,
    /// The system random number source is unavailable.
    #[error("system random number source is unavailable")]
    Random,
    /// TLS-ALPN-01 cannot be used for wildcard identifiers (RFC 8737 §3).
    #[error("TLS-ALPN-01 cannot validate wildcard identifier `{subject}`")]
    WildcardNotAllowed {
        /// The rejected identifier.
        subject: String,
    },
    /// An identifier type that this version does not recognize.
    #[error("unsupported identifier type `{subject}`")]
    UnsupportedSubject {
        /// The rejected identifier.
        subject: String,
    },
    /// JSON serialization failed.
    #[error("JSON serialization failed")]
    Json(#[from] serde_json::Error),
    /// Building a certificate or CSR failed.
    #[error("failed to build certificate or CSR")]
    Certificate(#[from] rcgen::Error),
    /// rustls rejected the certificate or private key.
    #[error("rustls rejected the certificate or private key")]
    Tls(#[from] rustls::Error),
    /// A protocol primitive is invalid.
    #[error(transparent)]
    Proto(#[from] ProtoError),
}
