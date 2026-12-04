use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::base64url::{self, TokenLength};
use crate::proto_error::ProtoError;

const KIND: &str = "DNS-01 TXT value";

/// DNS-01 TXT record value to publish: `base64url(SHA-256(key authorization))` (RFC 8555 §8.4).
///
/// It is a separate type so that the type system rules out mistakes such as writing the raw key
/// authorization into DNS as the TXT value: it can only hold an encoded 32-byte digest.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Dns01TxtValue(String);

impl Dns01TxtValue {
    /// Creates the TXT value from the SHA-256 digest of a key authorization.
    #[must_use]
    pub fn from_digest(digest: &[u8; 32]) -> Self {
        Self(base64url::encode(digest))
    }

    /// Validates and wraps an already encoded TXT value.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidToken`] if the value is not 43 characters long or does not
    /// decode to a 32-byte digest.
    pub fn try_new(value: &str) -> Result<Self, ProtoError> {
        Self::try_from(value.to_owned())
    }

    /// Returns the TXT record text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Dns01TxtValue {
    type Error = ProtoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        base64url::validate(&value, KIND, TokenLength::Sha256Digest)?;
        Ok(Self(value))
    }
}

impl FromStr for Dns01TxtValue {
    type Err = ProtoError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_new(value)
    }
}

impl From<Dns01TxtValue> for String {
    fn from(value: Dns01TxtValue) -> Self {
        value.0
    }
}

impl Display for Dns01TxtValue {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Dns01TxtValue {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
