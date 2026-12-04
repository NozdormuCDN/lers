use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::base64url::{self, TokenLength};
use crate::proto_error::ProtoError;

const KIND: &str = "challenge token";
/// RFC 8555 §8.3 requires at least 128 bits of entropy: 22 or more base64url characters.
const MIN_TOKEN_LEN: usize = 22;

/// Challenge token (RFC 8555 §8.3).
///
/// Only base64url characters are allowed, which also guarantees that building the HTTP-01 path
/// `/.well-known/acme-challenge/<token>` cannot lead to path traversal.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ChallengeToken(String);

impl ChallengeToken {
    /// Validates and wraps a challenge token.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidToken`] if the token is shorter than 22 characters or
    /// contains characters outside the base64url alphabet.
    pub fn try_new(value: &str) -> Result<Self, ProtoError> {
        Self::try_from(value.to_owned())
    }

    /// Returns the token text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ChallengeToken {
    type Error = ProtoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        base64url::validate(&value, KIND, TokenLength::AtLeast(MIN_TOKEN_LEN))?;
        Ok(Self(value))
    }
}

impl FromStr for ChallengeToken {
    type Err = ProtoError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_new(value)
    }
}

impl From<ChallengeToken> for String {
    fn from(token: ChallengeToken) -> Self {
        token.0
    }
}

impl Display for ChallengeToken {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ChallengeToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
