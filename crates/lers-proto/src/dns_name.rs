use std::fmt::{self, Display, Formatter};
use std::net::IpAddr;
use std::str::FromStr;

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use serde::{Deserialize, Serialize};

use crate::fqdn::Fqdn;
use crate::proto_error::ProtoError;

/// Prefix of a wildcard identifier.
const WILDCARD_PREFIX: &str = "*.";
/// Fixed label of the DNS-01 challenge record (RFC 8555 §8.4).
const ACME_CHALLENGE_LABEL: &str = "_acme-challenge";
/// Maximum length of a DNS name in text form, excluding the root dot.
const MAX_NAME_LEN: usize = 253;

/// DNS identifier (RFC 8555 `dns` type) that has passed IDNA normalization and syntax checks.
///
/// Construction converts internationalized domain names to lowercase ASCII Punycode, accepts only
/// LDH labels, and keeps exact domain names distinct from wildcards (the `*.` prefix). A single
/// trailing root dot is removed, so `example.com.` and `example.com` normalize to the same value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DnsName(String);

impl DnsName {
    /// Parses and normalizes a DNS name.
    ///
    /// # Errors
    ///
    /// - Returns [`ProtoError::InvalidDnsName`] if the input looks like an IP address; IP
    ///   addresses must use [`SubjectId::Ip`](crate::SubjectId::Ip).
    /// - Returns [`ProtoError::WildcardIp`] if the wildcard is followed by an IP address.
    /// - Returns [`ProtoError::InvalidDnsName`] if IDNA conversion fails, the name contains
    ///   non-LDH characters, or it exceeds the DNS length limits.
    pub fn try_new(input: &str) -> Result<Self, ProtoError> {
        let relative = input.strip_suffix('.').unwrap_or(input);
        let (is_wildcard, base) = match relative.strip_prefix(WILDCARD_PREFIX) {
            Some(base) => (true, base),
            None => (false, relative),
        };
        if base.parse::<IpAddr>().is_ok() {
            return Err(if is_wildcard {
                ProtoError::WildcardIp {
                    input: input.to_owned(),
                }
            } else {
                invalid(input, "IP addresses must use SubjectId::Ip")
            });
        }
        let ascii = Uts46::new()
            .to_ascii(
                base.as_bytes(),
                AsciiDenyList::STD3,
                Hyphens::Check,
                DnsLength::Verify,
            )
            .map_err(|_| invalid(input, "IDNA error, non-LDH characters, or excessive length"))?;
        let normalized = if is_wildcard {
            format!("{WILDCARD_PREFIX}{ascii}")
        } else {
            ascii.into_owned()
        };
        if normalized.len() > MAX_NAME_LEN {
            return Err(invalid(input, "total length exceeds 253 characters"));
        }
        Ok(Self(normalized))
    }

    /// Returns the normalized ASCII text; wildcards keep the `*.` prefix.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns whether this is a wildcard identifier.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with(WILDCARD_PREFIX)
    }

    /// Returns the base domain without the `*.` prefix; exact domain names are copied as is.
    #[must_use]
    pub fn base_domain(&self) -> DnsName {
        Self(self.base_str().to_owned())
    }

    /// Returns the FQDN of the base domain, with the root dot appended.
    #[must_use]
    pub fn to_fqdn(&self) -> Fqdn {
        Fqdn::from_validated(format!("{}.", self.base_str()))
    }

    /// Returns the DNS-01 challenge record name `_acme-challenge.<base domain>.`.
    ///
    /// A wildcard and its base domain share the same challenge record.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidFqdn`] if the base domain is so long that adding the
    /// `_acme-challenge.` label exceeds the DNS length limits.
    pub fn acme_challenge_fqdn(&self) -> Result<Fqdn, ProtoError> {
        Fqdn::try_new(&format!("{ACME_CHALLENGE_LABEL}.{}.", self.base_str()))
    }

    fn base_str(&self) -> &str {
        self.0.strip_prefix(WILDCARD_PREFIX).unwrap_or(&self.0)
    }
}

fn invalid(input: &str, reason: &'static str) -> ProtoError {
    ProtoError::InvalidDnsName {
        input: input.to_owned(),
        reason,
    }
}

impl Display for DnsName {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DnsName {
    type Err = ProtoError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::try_new(input)
    }
}

impl TryFrom<String> for DnsName {
    type Error = ProtoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(&value)
    }
}

impl From<DnsName> for String {
    fn from(name: DnsName) -> Self {
        name.0
    }
}

impl AsRef<str> for DnsName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
