use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::safe_name;
use crate::storage_error::StorageError;

const KIND: &str = "account ID";

/// Storage ID of an account, for example `default` or `tenant-a`.
///
/// It contains only ASCII letters, digits, `-`, `_` and `.`, does not start with `.`, and can
/// be used directly as a directory name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AccountId(String);

impl AccountId {
    /// Validates `input` and creates an account ID.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidName`] if `input` is not safe to use as a directory name.
    pub fn try_new(input: &str) -> Result<Self, StorageError> {
        safe_name::validate(KIND, input)?;
        Ok(Self(input.to_owned()))
    }

    /// Returns the ID as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AccountId {
    type Error = StorageError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        safe_name::validate(KIND, &value)?;
        Ok(Self(value))
    }
}

impl FromStr for AccountId {
    type Err = StorageError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::try_new(input)
    }
}

impl From<AccountId> for String {
    fn from(value: AccountId) -> Self {
        value.0
    }
}

impl Display for AccountId {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for AccountId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
