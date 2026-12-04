use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::base64url::{self, TokenLength};
use crate::proto_error::ProtoError;

const KIND: &str = "Replay-Nonce";

/// One-time anti-replay nonce the server sends in the `Replay-Nonce` header (RFC 8555 §6.5).
///
/// The RFC requires clients to ignore invalid values, so construction only accepts non-empty
/// base64url text.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ReplayNonce(String);

impl ReplayNonce {
    /// Validates and wraps a nonce value.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidToken`] if the value is empty or contains characters outside
    /// the base64url alphabet.
    pub fn try_new(value: &str) -> Result<Self, ProtoError> {
        Self::try_from(value.to_owned())
    }

    /// Returns the nonce text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ReplayNonce {
    type Error = ProtoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        base64url::validate(&value, KIND, TokenLength::AtLeast(1))?;
        Ok(Self(value))
    }
}

impl FromStr for ReplayNonce {
    type Err = ProtoError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_new(value)
    }
}

impl From<ReplayNonce> for String {
    fn from(nonce: ReplayNonce) -> Self {
        nonce.0
    }
}

impl Display for ReplayNonce {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ReplayNonce {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
