use std::fmt::{self, Display, Formatter};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::Url;

use crate::challenge_token::ChallengeToken;
use crate::problem_details::ProblemDetails;

/// ALPN protocol ID used by TLS-ALPN-01 validation (RFC 8737 §6.2).
pub const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

/// Challenge type.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
#[non_exhaustive]
pub enum ChallengeType {
    /// HTTP-01 (RFC 8555 §8.3).
    Http01,
    /// DNS-01 (RFC 8555 §8.4).
    Dns01,
    /// TLS-ALPN-01 (RFC 8737).
    TlsAlpn01,
    /// Challenge type that this version does not recognize; holds the original name.
    Unknown(String),
}

impl ChallengeType {
    /// Returns the protocol name of the challenge type, for example `dns-01`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Http01 => "http-01",
            Self::Dns01 => "dns-01",
            Self::TlsAlpn01 => "tls-alpn-01",
            Self::Unknown(name) => name,
        }
    }
}

impl From<String> for ChallengeType {
    fn from(name: String) -> Self {
        match name.as_str() {
            "http-01" => Self::Http01,
            "dns-01" => Self::Dns01,
            "tls-alpn-01" => Self::TlsAlpn01,
            _ => Self::Unknown(name),
        }
    }
}

impl From<ChallengeType> for String {
    fn from(kind: ChallengeType) -> Self {
        match kind {
            ChallengeType::Unknown(name) => name,
            known => known.as_str().to_owned(),
        }
    }
}

impl Display for ChallengeType {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Challenge status (RFC 8555 §7.1.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChallengeStatus {
    /// Validation has not started yet.
    Pending,
    /// The server is validating the challenge.
    Processing,
    /// Validation succeeded.
    Valid,
    /// Validation failed.
    Invalid,
}

/// Challenge resource returned by the server (RFC 8555 §7.1.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Challenge {
    /// Challenge type.
    #[serde(rename = "type")]
    pub kind: ChallengeType,
    /// Challenge URL; the client POSTs to it to trigger validation.
    pub url: Url,
    /// Challenge status.
    pub status: ChallengeStatus,
    /// Time at which validation succeeded.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub validated: Option<OffsetDateTime>,
    /// Reason why validation failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ProblemDetails>,
    /// Challenge token; all three standard challenge types carry one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<ChallengeToken>,
}
