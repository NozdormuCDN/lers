use thiserror::Error;

/// Error returned when a protocol primitive is rejected during construction or parsing.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ProtoError {
    /// The input is not a valid DNS identifier.
    #[error("invalid DNS name `{input}`: {reason}")]
    InvalidDnsName {
        /// Original input.
        input: String,
        /// Reason for the rejection.
        reason: &'static str,
    },
    /// The input is not a valid fully qualified domain name.
    #[error("invalid FQDN `{input}`: {reason}")]
    InvalidFqdn {
        /// Original input.
        input: String,
        /// Reason for the rejection.
        reason: &'static str,
    },
    /// A wildcard identifier was requested for an IP address, which RFC 8738 does not allow.
    #[error("IP address `{input}` cannot use a wildcard (RFC 8738)")]
    WildcardIp {
        /// Original input.
        input: String,
    },
    /// A base64url token field is malformed.
    #[error("invalid {kind}: {reason}")]
    InvalidToken {
        /// Protocol name of the field, for example `Replay-Nonce`.
        kind: &'static str,
        /// Reason for the rejection.
        reason: &'static str,
    },
    /// The ARI CertID is malformed.
    #[error("invalid ARI CertID `{input}`: {reason}")]
    InvalidAriCertId {
        /// Original input.
        input: String,
        /// Reason for the rejection.
        reason: &'static str,
    },
    /// The revocation reason name is not recognized.
    #[error("unknown revocation reason `{input}`")]
    UnknownRevocationReason {
        /// Original input.
        input: String,
    },
}
