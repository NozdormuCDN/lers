use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::base64url::{self, TokenLength};
use crate::proto_error::ProtoError;

const KIND: &str = "JWK Thumbprint";

/// RFC 7638 JWK Thumbprint of the account public key: `base64url(SHA-256(canonical JWK))`.
///
/// `lers-crypto` computes the digest; this type only guarantees that the value is a valid
/// encoding of a 32-byte digest.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct JwkThumbprint(String);

impl JwkThumbprint {
    /// Creates a thumbprint from a SHA-256 digest.
    #[must_use]
    pub fn from_digest(digest: &[u8; 32]) -> Self {
        Self(base64url::encode(digest))
    }

    /// Validates and wraps an already encoded thumbprint.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidToken`] if the value is not 43 characters long or does not
    /// decode to a 32-byte digest.
    pub fn try_new(value: &str) -> Result<Self, ProtoError> {
        Self::try_from(value.to_owned())
    }

    /// Returns the encoded thumbprint text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for JwkThumbprint {
    type Error = ProtoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        base64url::validate(&value, KIND, TokenLength::Sha256Digest)?;
        Ok(Self(value))
    }
}

impl FromStr for JwkThumbprint {
    type Err = ProtoError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_new(value)
    }
}

impl From<JwkThumbprint> for String {
    fn from(thumbprint: JwkThumbprint) -> Self {
        thumbprint.0
    }
}

impl Display for JwkThumbprint {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for JwkThumbprint {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
