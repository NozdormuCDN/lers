use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use serde::{Deserialize, Serialize};

use crate::proto_error::ProtoError;

/// ASCII characters allowed in an FQDN are LDH plus underscore (needed by service labels such as
/// `_acme-challenge`); all other punctuation is rejected.
const FQDN_DENY_LIST: AsciiDenyList = AsciiDenyList::new(true, "!\"#$%&'()*+,/:;<=>?@[\\]^`{|}~");

/// Fully qualified domain name ending in the root dot `.`, used only for DNS record operations
/// (for example `_acme-challenge.example.com.`).
///
/// The type itself guarantees that the name is absolute, so DNS provider implementations can no
/// longer write the wrong record because a search domain was appended to a relative name. Input
/// may or may not include the trailing root dot; the constructed value always has one.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Fqdn(String);

impl Fqdn {
    /// Parses and normalizes a fully qualified domain name.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidFqdn`] if IDNA conversion fails, or if the name contains
    /// characters other than LDH and underscore, has an empty label, or exceeds the DNS length
    /// limits.
    pub fn try_new(input: &str) -> Result<Self, ProtoError> {
        let relative = input.strip_suffix('.').unwrap_or(input);
        let ascii = Uts46::new()
            .to_ascii(
                relative.as_bytes(),
                FQDN_DENY_LIST,
                Hyphens::Allow,
                DnsLength::Verify,
            )
            .map_err(|_| ProtoError::InvalidFqdn {
                input: input.to_owned(),
                reason: "IDNA error, invalid characters, or excessive length",
            })?;
        Ok(Self(format!("{ascii}.")))
    }

    /// Wraps an FQDN already known to be valid; the caller guarantees the trailing root dot.
    pub(crate) fn from_validated(value: String) -> Self {
        debug_assert!(
            value.ends_with('.'),
            "FQDN must end with the root dot, got {value:?}"
        );
        Self(value)
    }

    /// Returns the full text, including the root dot.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the text without the root dot, for DNS APIs that only accept relative names.
    #[must_use]
    pub fn without_trailing_dot(&self) -> &str {
        self.0.strip_suffix('.').unwrap_or(&self.0)
    }

    /// Returns the parent domain, or `None` for a top-level domain, whose parent is the root.
    #[must_use]
    pub fn parent(&self) -> Option<Fqdn> {
        let (_, parent) = self.0.split_once('.')?;
        if parent.is_empty() {
            return None;
        }
        Some(Self(parent.to_owned()))
    }
}

impl Display for Fqdn {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Fqdn {
    type Err = ProtoError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::try_new(input)
    }
}

impl TryFrom<String> for Fqdn {
    type Error = ProtoError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(&value)
    }
}

impl From<Fqdn> for String {
    fn from(fqdn: Fqdn) -> Self {
        fqdn.0
    }
}

impl AsRef<str> for Fqdn {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
