use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::base64url;
use crate::proto_error::ProtoError;

/// Unique certificate identifier for RFC 9773 ACME Renewal Information.
///
/// The format is `base64url(AKI keyIdentifier) "." base64url(serial number DER content bytes)`,
/// with the `=` padding stripped from both parts. The serial number part holds the content bytes
/// of the INTEGER (without tag and length) and keeps a leading `0x00` if there is one.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AriCertId(String);

impl AriCertId {
    /// Creates a CertID from the Authority Key Identifier (AKI `keyIdentifier`) and the serial
    /// number content bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidAriCertId`] if either part is empty.
    pub fn try_new(key_identifier: &[u8], serial_number: &[u8]) -> Result<Self, ProtoError> {
        if key_identifier.is_empty() || serial_number.is_empty() {
            return Err(ProtoError::InvalidAriCertId {
                input: String::new(),
                reason: "AKI and serial number must both be non-empty",
            });
        }
        Ok(Self(format!(
            "{}.{}",
            base64url::encode(key_identifier),
            base64url::encode(serial_number)
        )))
    }

    /// Returns the full CertID text, ready to append to the `renewalInfo` URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the encoded AKI `keyIdentifier` part.
    #[must_use]
    pub fn key_identifier_part(&self) -> &str {
        self.0.split_once('.').map_or("", |(aki, _)| aki)
    }

    /// Returns the encoded serial number part.
    #[must_use]
    pub fn serial_part(&self) -> &str {
        self.0.split_once('.').map_or("", |(_, serial)| serial)
    }
}

impl TryFrom<String> for AriCertId {
    type Error = ProtoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let invalid = |reason| ProtoError::InvalidAriCertId {
            input: value.clone(),
            reason,
        };
        let Some((aki, serial)) = value.split_once('.') else {
            return Err(invalid("missing `.` separator"));
        };
        if aki.is_empty() || serial.is_empty() {
            return Err(invalid("AKI and serial number must both be non-empty"));
        }
        if base64url::decode(aki).is_err() || base64url::decode(serial).is_err() {
            return Err(invalid("both parts must be unpadded base64url"));
        }
        Ok(Self(value))
    }
}

impl FromStr for AriCertId {
    type Err = ProtoError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_from(value.to_owned())
    }
}

impl From<AriCertId> for String {
    fn from(id: AriCertId) -> Self {
        id.0
    }
}

impl Display for AriCertId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for AriCertId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
