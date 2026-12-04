use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::{Serialize, Serializer};

use crate::proto_error::ProtoError;

/// Certificate revocation reason, limited to the subset of RFC 5280 §5.3.1 `CRLReason` codes
/// that ACME CAs commonly accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RevocationReason {
    /// No reason specified (code 0).
    Unspecified,
    /// The private key was compromised (code 1).
    KeyCompromise,
    /// The subject's information changed (code 3).
    AffiliationChanged,
    /// Superseded by a new certificate (code 4).
    Superseded,
    /// Operations have ceased (code 5).
    CessationOfOperation,
}

impl RevocationReason {
    /// Returns the numeric code defined by RFC 5280.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::KeyCompromise => 1,
            Self::AffiliationChanged => 3,
            Self::Superseded => 4,
            Self::CessationOfOperation => 5,
        }
    }

    /// Returns the kebab-case name used on the command line and in configuration files.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::KeyCompromise => "key-compromise",
            Self::AffiliationChanged => "affiliation-changed",
            Self::Superseded => "superseded",
            Self::CessationOfOperation => "cessation-of-operation",
        }
    }
}

impl Serialize for RevocationReason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.code())
    }
}

impl FromStr for RevocationReason {
    type Err = ProtoError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let reason = match input {
            "unspecified" => Self::Unspecified,
            "key-compromise" => Self::KeyCompromise,
            "affiliation-changed" => Self::AffiliationChanged,
            "superseded" => Self::Superseded,
            "cessation-of-operation" => Self::CessationOfOperation,
            _ => {
                return Err(ProtoError::UnknownRevocationReason {
                    input: input.to_owned(),
                });
            }
        };
        Ok(reason)
    }
}

impl Display for RevocationReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// `revokeCert` request payload (RFC 8555 §7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RevokeCertificate<'cert> {
    /// DER certificate, encoded as base64url.
    pub certificate: &'cert str,
    /// Revocation reason; when absent, the CA treats it as `unspecified`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<RevocationReason>,
}
