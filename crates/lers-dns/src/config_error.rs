use std::fmt;
use std::io;
use std::path::PathBuf;

use serde::de::{self, Expected, Unexpected};
use thiserror::Error;

/// Error in the configuration of a DNS provider.
///
/// Messages name the key of a setting but never repeat its value, because any value can be a
/// credential.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// A setting does not fit the provider's configuration type.
    #[error("{}{message}", KeyPrefix(.key))]
    Invalid {
        /// Dotted key of the setting, such as `env.API_TOKEN` or `args[1]`; empty when the
        /// message concerns the configuration as a whole.
        key: String,
        /// Reason.
        message: String,
    },
    /// A setting is given both directly and as a file reference.
    #[error("`{key}` and `{key}_file` cannot both be set")]
    DuplicateSetting {
        /// Dotted key of the setting.
        key: String,
    },
    /// The value of a file reference is not a path.
    #[error("`{key}_file` must be a file path")]
    InvalidFileReference {
        /// Dotted key of the setting that the file would set.
        key: String,
    },
    /// The file named by a file reference cannot be used.
    #[error("cannot read `{}`, named by `{key}_file`", .path.display())]
    ReadFile {
        /// Dotted key of the setting that the file would set.
        key: String,
        /// File path.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
}

impl ConfigError {
    /// Places an error about a value under the key of the table entry that holds the value.
    pub(crate) fn under_key(self, key: &str) -> Self {
        self.under(key.to_owned())
    }

    /// Places an error about a value under its index in the array that holds it.
    pub(crate) fn under_index(self, index: usize) -> Self {
        self.under(format!("[{index}]"))
    }

    fn under(self, parent: String) -> Self {
        match self {
            Self::Invalid { key, message } => Self::Invalid {
                key: join_key(parent, &key),
                message,
            },
            other => other,
        }
    }
}

/// Joins the dotted key of a table or array with the dotted key of a value inside it.
pub(crate) fn join_key(parent: String, child: &str) -> String {
    if parent.is_empty() || child.is_empty() || child.starts_with('[') {
        parent + child
    } else {
        parent + "." + child
    }
}

impl de::Error for ConfigError {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self::Invalid {
            key: String::new(),
            message: message.to_string(),
        }
    }

    fn invalid_type(unexpected: Unexpected<'_>, expected: &dyn Expected) -> Self {
        Self::custom(format_args!(
            "invalid type: {}, expected {expected}",
            Redacted(unexpected)
        ))
    }

    fn invalid_value(unexpected: Unexpected<'_>, expected: &dyn Expected) -> Self {
        Self::custom(format_args!(
            "invalid value: {}, expected {expected}",
            Redacted(unexpected)
        ))
    }

    // serde's message repeats the variant, which is a configured value.
    fn unknown_variant(_variant: &str, expected: &'static [&'static str]) -> Self {
        if expected.is_empty() {
            Self::custom("unknown variant, there are no variants")
        } else {
            Self::custom(format_args!(
                "unknown variant, expected {}",
                OneOf(expected)
            ))
        }
    }
}

/// Writes "`key`: " before a message about that key, or nothing for the configuration as a whole.
struct KeyPrefix<'a>(&'a str);

impl fmt::Display for KeyPrefix<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            Ok(())
        } else {
            write!(formatter, "`{}`: ", self.0)
        }
    }
}

/// Describes an unexpected value like serde does, except that strings and characters are not
/// repeated.
struct Redacted<'a>(Unexpected<'a>);

impl fmt::Display for Redacted<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Unexpected::Str(_) => formatter.write_str("string"),
            Unexpected::Char(_) => formatter.write_str("character"),
            unexpected => fmt::Display::fmt(&unexpected, formatter),
        }
    }
}

/// Lists the expected variants like serde does.
struct OneOf(&'static [&'static str]);

impl fmt::Display for OneOf {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            [only] => write!(formatter, "`{only}`"),
            [first, second] => write!(formatter, "`{first}` or `{second}`"),
            names => {
                formatter.write_str("one of ")?;
                for (index, name) in names.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    write!(formatter, "`{name}`")?;
                }
                Ok(())
            }
        }
    }
}
