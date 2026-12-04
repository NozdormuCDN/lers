use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use lers_proto::SubjectId;
use serde::{Deserialize, Serialize};

use crate::safe_name;
use crate::storage_error::StorageError;

const KIND: &str = "certificate name";

/// Storage name of a certificate lineage, for example `example.com` or `_.example.com`.
///
/// It contains only ASCII letters, digits, `-`, `_` and `.`, does not start with `.`, and can
/// be used directly as a directory name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CertName(String);

impl CertName {
    /// Validates `input` and creates a certificate name.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidName`] if `input` is not safe to use as a directory name.
    pub fn try_new(input: &str) -> Result<Self, StorageError> {
        safe_name::validate(KIND, input)?;
        Ok(Self(input.to_owned()))
    }

    /// Derives the default name from the first identifier of a certificate.
    ///
    /// A wildcard `*.` becomes `_.`, and each `:` of an IPv6 address becomes `-`.
    #[must_use]
    pub fn from_subject(subject: &SubjectId) -> Self {
        let text = subject.to_string();
        let text = match text.strip_prefix("*.") {
            Some(base) => format!("_.{base}"),
            None => text,
        };
        let name: String = text
            .chars()
            .map(|character| {
                if u8::try_from(character).is_ok_and(safe_name::is_allowed) {
                    character
                } else {
                    '-'
                }
            })
            .collect();
        debug_assert!(
            safe_name::validate(KIND, &name).is_ok(),
            "derived name must be valid"
        );
        Self(name)
    }

    /// Returns the name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CertName {
    type Error = StorageError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        safe_name::validate(KIND, &value)?;
        Ok(Self(value))
    }
}

impl FromStr for CertName {
    type Err = StorageError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::try_new(input)
    }
}

impl From<CertName> for String {
    fn from(value: CertName) -> Self {
        value.0
    }
}

impl Display for CertName {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for CertName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
