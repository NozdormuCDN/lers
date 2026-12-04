use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::Deserialize;
use thiserror::Error;
use url::Url;

const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const PEBBLE: &str = "https://localhost:14000/dir";

/// ACME directory URL: a built-in alias (`letsencrypt`, `letsencrypt-staging`, `pebble`) or an
/// https URL.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct CaDirectory(Url);

/// Invalid directory URL.
#[derive(Debug, Error)]
pub(crate) enum CaDirectoryError {
    /// Not a valid URL.
    #[error("`{input}` is neither a built-in alias nor a valid URL")]
    InvalidUrl {
        /// The input.
        input: String,
        /// The parse error.
        #[source]
        source: url::ParseError,
    },
    /// Not an https URL.
    #[error("ACME directory must use https: `{input}`")]
    InsecureScheme {
        /// The input.
        input: String,
    },
}

impl CaDirectory {
    /// Directory URL.
    pub(crate) fn url(&self) -> &Url {
        &self.0
    }
}

impl FromStr for CaDirectory {
    type Err = CaDirectoryError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let target = match input {
            "letsencrypt" => LETSENCRYPT,
            "letsencrypt-staging" => LETSENCRYPT_STAGING,
            "pebble" => PEBBLE,
            other => other,
        };
        let url = Url::parse(target).map_err(|source| CaDirectoryError::InvalidUrl {
            input: input.to_owned(),
            source,
        })?;
        if url.scheme() != "https" {
            return Err(CaDirectoryError::InsecureScheme {
                input: input.to_owned(),
            });
        }
        Ok(Self(url))
    }
}

impl TryFrom<String> for CaDirectory {
    type Error = CaDirectoryError;

    fn try_from(input: String) -> Result<Self, Self::Error> {
        input.parse()
    }
}

impl Display for CaDirectory {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_expand_to_known_directories() {
        let staging: Result<CaDirectory, _> = "letsencrypt-staging".parse();
        assert_eq!(
            staging.ok().map(|directory| directory.to_string()),
            Some(LETSENCRYPT_STAGING.to_owned())
        );
        let custom: Result<CaDirectory, _> = "https://ca.example/acme/directory".parse();
        assert!(custom.is_ok());
    }

    #[test]
    fn plain_http_and_garbage_are_rejected() {
        assert!(matches!(
            "http://ca.example/dir".parse::<CaDirectory>(),
            Err(CaDirectoryError::InsecureScheme { .. })
        ));
        assert!(matches!(
            "lets encrypt".parse::<CaDirectory>(),
            Err(CaDirectoryError::InvalidUrl { .. })
        ));
    }
}
