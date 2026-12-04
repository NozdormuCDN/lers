use std::borrow::Cow;
use std::fmt::{self, Display, Formatter};

use serde::{Deserialize, Serialize};

/// Common prefix of ACME error type URNs (RFC 8555 §6.7).
const ACME_ERROR_PREFIX: &str = "urn:ietf:params:acme:error:";
/// Value that RFC 7807 prescribes for `type` when the member is absent.
const ABOUT_BLANK: &str = "about:blank";

/// Strongly typed representation of the RFC 7807 problem details `type` field.
///
/// Registered error codes in the `urn:ietf:params:acme:error:*` namespace map to named variants;
/// every other URI (including CA-specific types and `about:blank`) is kept verbatim in
/// [`AcmeErrorCode::Unknown`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
#[non_exhaustive]
pub enum AcmeErrorCode {
    /// The requested account does not exist.
    AccountDoesNotExist,
    /// The certificate named in the order's `replaces` field has already been replaced (RFC 9773).
    AlreadyReplaced,
    /// The certificate has already been revoked.
    AlreadyRevoked,
    /// The CSR is unacceptable.
    BadCsr,
    /// The nonce is unacceptable; the client should re-sign the request with a fresh nonce.
    BadNonce,
    /// The JWS public key is not accepted.
    BadPublicKey,
    /// The revocation reason is not accepted.
    BadRevocationReason,
    /// The JWS signature algorithm is not supported.
    BadSignatureAlgorithm,
    /// CAA records forbid the CA from issuing the certificate.
    Caa,
    /// Compound error; see `subproblems` for details.
    Compound,
    /// The server could not connect to the validation target.
    Connection,
    /// A DNS query failed.
    Dns,
    /// The server requires External Account Binding (EAB).
    ExternalAccountRequired,
    /// The challenge response did not match what the server expected.
    IncorrectResponse,
    /// A contact URL is invalid.
    InvalidContact,
    /// The server does not support the requested certificate profile
    /// (draft-ietf-acme-profiles-03 §4).
    InvalidProfile,
    /// The request is malformed.
    Malformed,
    /// The order is not ready yet and cannot be finalized.
    OrderNotReady,
    /// The request exceeded a rate limit.
    RateLimited,
    /// The server refuses to issue a certificate for this identifier.
    RejectedIdentifier,
    /// The server encountered an internal error.
    ServerInternal,
    /// An error occurred during TLS validation.
    Tls,
    /// The client lacks sufficient authorization.
    Unauthorized,
    /// The contact URL uses an unsupported scheme.
    UnsupportedContact,
    /// The identifier type is not supported.
    UnsupportedIdentifier,
    /// Manual action is required, for example agreeing to new terms of service.
    UserActionRequired,
    /// Unregistered error type; holds the full `type` URI.
    Unknown(String),
}

impl AcmeErrorCode {
    /// Parses an error code from a full `type` URI.
    #[must_use]
    pub fn from_type_uri(uri: &str) -> Self {
        if let Some(code) = uri.strip_prefix(ACME_ERROR_PREFIX)
            && let Some(known) = Self::from_registered_code(code)
        {
            return known;
        }
        Self::Unknown(uri.to_owned())
    }

    /// Returns the full `type` URI.
    #[must_use]
    pub fn type_uri(&self) -> Cow<'_, str> {
        match self.registered_code() {
            Some(code) => Cow::Owned(format!("{ACME_ERROR_PREFIX}{code}")),
            None => match self {
                Self::Unknown(uri) => Cow::Borrowed(uri),
                _ => Cow::Borrowed(ABOUT_BLANK),
            },
        }
    }

    /// Returns `about:blank`, the value RFC 7807 uses when `type` is absent.
    pub(crate) fn about_blank() -> Self {
        Self::Unknown(ABOUT_BLANK.to_owned())
    }

    fn from_registered_code(code: &str) -> Option<Self> {
        let known = match code {
            "accountDoesNotExist" => Self::AccountDoesNotExist,
            "alreadyReplaced" => Self::AlreadyReplaced,
            "alreadyRevoked" => Self::AlreadyRevoked,
            "badCSR" => Self::BadCsr,
            "badNonce" => Self::BadNonce,
            "badPublicKey" => Self::BadPublicKey,
            "badRevocationReason" => Self::BadRevocationReason,
            "badSignatureAlgorithm" => Self::BadSignatureAlgorithm,
            "caa" => Self::Caa,
            "compound" => Self::Compound,
            "connection" => Self::Connection,
            "dns" => Self::Dns,
            "externalAccountRequired" => Self::ExternalAccountRequired,
            "incorrectResponse" => Self::IncorrectResponse,
            "invalidContact" => Self::InvalidContact,
            "invalidProfile" => Self::InvalidProfile,
            "malformed" => Self::Malformed,
            "orderNotReady" => Self::OrderNotReady,
            "rateLimited" => Self::RateLimited,
            "rejectedIdentifier" => Self::RejectedIdentifier,
            "serverInternal" => Self::ServerInternal,
            "tls" => Self::Tls,
            "unauthorized" => Self::Unauthorized,
            "unsupportedContact" => Self::UnsupportedContact,
            "unsupportedIdentifier" => Self::UnsupportedIdentifier,
            "userActionRequired" => Self::UserActionRequired,
            _ => return None,
        };
        Some(known)
    }

    fn registered_code(&self) -> Option<&'static str> {
        let code = match self {
            Self::AccountDoesNotExist => "accountDoesNotExist",
            Self::AlreadyReplaced => "alreadyReplaced",
            Self::AlreadyRevoked => "alreadyRevoked",
            Self::BadCsr => "badCSR",
            Self::BadNonce => "badNonce",
            Self::BadPublicKey => "badPublicKey",
            Self::BadRevocationReason => "badRevocationReason",
            Self::BadSignatureAlgorithm => "badSignatureAlgorithm",
            Self::Caa => "caa",
            Self::Compound => "compound",
            Self::Connection => "connection",
            Self::Dns => "dns",
            Self::ExternalAccountRequired => "externalAccountRequired",
            Self::IncorrectResponse => "incorrectResponse",
            Self::InvalidContact => "invalidContact",
            Self::InvalidProfile => "invalidProfile",
            Self::Malformed => "malformed",
            Self::OrderNotReady => "orderNotReady",
            Self::RateLimited => "rateLimited",
            Self::RejectedIdentifier => "rejectedIdentifier",
            Self::ServerInternal => "serverInternal",
            Self::Tls => "tls",
            Self::Unauthorized => "unauthorized",
            Self::UnsupportedContact => "unsupportedContact",
            Self::UnsupportedIdentifier => "unsupportedIdentifier",
            Self::UserActionRequired => "userActionRequired",
            Self::Unknown(_) => return None,
        };
        Some(code)
    }
}

impl From<String> for AcmeErrorCode {
    fn from(uri: String) -> Self {
        Self::from_type_uri(&uri)
    }
}

impl From<AcmeErrorCode> for String {
    fn from(code: AcmeErrorCode) -> Self {
        code.type_uri().into_owned()
    }
}

impl Display for AcmeErrorCode {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.type_uri())
    }
}
