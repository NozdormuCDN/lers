use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::challenge_token::ChallengeToken;
use crate::jwk_thumbprint::JwkThumbprint;
use crate::proto_error::ProtoError;

/// Key authorization of a challenge: `token || "." || base64url(JWK Thumbprint)` (RFC 8555 §8.1).
///
/// HTTP-01 serves this value directly; DNS-01 and TLS-ALPN-01 use its SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct KeyAuthorization(String);

impl KeyAuthorization {
    /// Joins a challenge token and the account public key thumbprint into a key authorization.
    #[must_use]
    pub fn new(token: &ChallengeToken, thumbprint: &JwkThumbprint) -> Self {
        Self(format!("{token}.{thumbprint}"))
    }

    /// Validates and wraps an already concatenated key authorization.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidToken`] if the `.` separator is missing or the token or
    /// thumbprint part is invalid.
    pub fn try_new(value: &str) -> Result<Self, ProtoError> {
        Self::try_from(value.to_owned())
    }

    /// Returns the key authorization text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for KeyAuthorization {
    type Error = ProtoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let Some((token, thumbprint)) = value.split_once('.') else {
            return Err(ProtoError::InvalidToken {
                kind: "key authorization",
                reason: "missing `.` separator",
            });
        };
        ChallengeToken::try_new(token)?;
        JwkThumbprint::try_new(thumbprint)?;
        Ok(Self(value))
    }
}

impl FromStr for KeyAuthorization {
    type Err = ProtoError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_new(value)
    }
}

impl From<KeyAuthorization> for String {
    fn from(key_authorization: KeyAuthorization) -> Self {
        key_authorization.0
    }
}

impl Display for KeyAuthorization {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for KeyAuthorization {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
