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
    /// A trust anchor ID is malformed (draft-ietf-tls-trust-anchor-ids-08 §4).
    #[cfg(feature = "mtc")]
    #[error("invalid trust anchor ID: {reason}")]
    InvalidTrustAnchorId {
        /// Reason for the rejection.
        reason: &'static str,
    },
    /// A trust anchor ID pattern is malformed (draft-ietf-tls-trust-anchor-ids-08 §5.3.1).
    #[cfg(feature = "mtc")]
    #[error("invalid trust anchor ID pattern: {reason}")]
    InvalidTrustAnchorIdPattern {
        /// Reason for the rejection.
        reason: &'static str,
    },
    /// A certificate property list is malformed (draft-ietf-tls-trust-anchor-ids-08 §7).
    #[cfg(feature = "mtc")]
    #[error("invalid certificate property list: {reason}")]
    InvalidCertificateProperties {
        /// Reason for the rejection.
        reason: &'static str,
    },
    /// A certification path in the `application/pem-certificate-chain-with-properties` format is
    /// malformed (draft-ietf-tls-trust-anchor-ids-08 §7.3).
    #[cfg(feature = "mtc")]
    #[error("invalid PEM certification path: {reason}")]
    InvalidCertificatePath {
        /// Reason for the rejection.
        reason: &'static str,
    },
    /// The proof of a Merkle Tree Certificate is malformed
    /// (draft-ietf-plants-merkle-tree-certs-09 §6.2).
    #[cfg(feature = "mtc")]
    #[error("invalid Merkle Tree Certificate proof: {reason}")]
    InvalidMtcProof {
        /// Reason for the rejection.
        reason: &'static str,
    },
}
