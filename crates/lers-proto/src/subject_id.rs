use std::fmt::{self, Display, Formatter};
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::dns_name::DnsName;
use crate::proto_error::ProtoError;

/// ACME certificate subject identifier: the RFC 8555 `dns` type or the RFC 8738 `ip` type.
///
/// The wire format is `{"type": "dns", "value": "example.com"}`. Construction already rules out
/// wildcard IP identifiers, so an invalid request such as "issue a wildcard certificate for an IP
/// address" cannot even be expressed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
#[non_exhaustive]
pub enum SubjectId {
    /// DNS name identifier, possibly a wildcard.
    Dns(DnsName),
    /// IP address identifier (RFC 8738), never a wildcard.
    Ip(IpAddr),
}

impl SubjectId {
    /// Parses an identifier from command-line or configuration text: text that parses as an IP
    /// address becomes [`SubjectId::Ip`], and anything else is treated as a DNS name.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::WildcardIp`] if `*.` is followed by an IP address, or
    /// [`ProtoError::InvalidDnsName`] if the DNS name is invalid.
    pub fn try_new(input: &str) -> Result<Self, ProtoError> {
        if let Ok(ip) = input.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        DnsName::try_new(input).map(Self::Dns)
    }

    /// Returns whether this is a wildcard identifier.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        match self {
            Self::Dns(name) => name.is_wildcard(),
            Self::Ip(_) => false,
        }
    }

    /// Returns the DNS name, or `None` for an IP identifier.
    #[must_use]
    pub fn as_dns(&self) -> Option<&DnsName> {
        match self {
            Self::Dns(name) => Some(name),
            Self::Ip(_) => None,
        }
    }

    /// Returns the value of the `type` field in the ACME wire format.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Dns(_) => "dns",
            Self::Ip(_) => "ip",
        }
    }
}

impl Display for SubjectId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(name) => Display::fmt(name, f),
            Self::Ip(ip) => Display::fmt(ip, f),
        }
    }
}

impl FromStr for SubjectId {
    type Err = ProtoError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::try_new(input)
    }
}

impl From<DnsName> for SubjectId {
    fn from(name: DnsName) -> Self {
        Self::Dns(name)
    }
}

impl From<IpAddr> for SubjectId {
    fn from(ip: IpAddr) -> Self {
        Self::Ip(ip)
    }
}
