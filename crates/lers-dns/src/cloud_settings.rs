//! The settings that the configurations of the cloud providers share, and the checks of their
//! values.
//!
//! A check returns a [`ConfigError`] that names the setting; the engine that builds the provider
//! adds the provider kind.

use std::num::NonZeroU64;

use secrecy::{ExposeSecret, SecretString};

use crate::config_error::ConfigError;
use crate::field_spec::FieldSpec;

/// Default timeout for a single API request, in seconds.
const DEFAULT_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::new(30).unwrap();

/// The `timeout_secs` setting.
pub(crate) const TIMEOUT_SECS: FieldSpec = FieldSpec::optional(
    "timeout_secs",
    "Timeout for a single API request, in seconds",
)
.with_default("30");

/// The default of the `timeout_secs` setting, for `#[serde(default = "…")]`.
pub(crate) fn default_timeout_secs() -> NonZeroU64 {
    DEFAULT_TIMEOUT_SECS
}

/// Returns the error of the setting `key`, which `message` describes without repeating the value.
pub(crate) fn invalid(key: &str, message: &str) -> ConfigError {
    ConfigError::Invalid {
        key: key.to_owned(),
        message: message.to_owned(),
    }
}

/// Checks that the secret setting `key`, if it is set, can be sent as a header value as it is:
/// visible ASCII characters without spaces.
pub(crate) fn check_header_value(
    key: &str,
    value: Option<&SecretString>,
) -> Result<(), ConfigError> {
    if let Some(value) = value {
        let value = value.expose_secret();
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(invalid(
                key,
                "must be visible ASCII characters without spaces",
            ));
        }
    }
    Ok(())
}

/// Checks that the secret setting `key`, such as the key of a request signature, is not empty.
#[cfg(feature = "_signing")]
pub(crate) fn check_not_empty(key: &str, value: &SecretString) -> Result<(), ConfigError> {
    if value.expose_secret().is_empty() {
        return Err(invalid(key, "must not be empty"));
    }
    Ok(())
}

/// Checks that the setting `key` is a host name, as the endpoint of a signed API is; `example` is
/// one.
#[cfg(feature = "_signing")]
pub(crate) fn check_host_name(key: &str, value: &str, example: &str) -> Result<(), ConfigError> {
    let valid = !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'));
    if !valid {
        return Err(invalid(
            key,
            &format!("must be a host name such as `{example}`"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(result: Result<(), ConfigError>) -> String {
        result.expect_err("the value must be rejected").to_string()
    }

    #[test]
    fn header_values_are_visible_ascii_without_spaces() {
        assert!(check_header_value("token", None).is_ok());
        assert!(check_header_value("token", Some(&SecretString::from("Gc4T-token_1"))).is_ok());
        for value in ["", "two words", "line\nbreak", "tab\t", "caf\u{e9}"] {
            let error = message(check_header_value(
                "token",
                Some(&SecretString::from(value)),
            ));
            assert_eq!(
                error, "`token`: must be visible ASCII characters without spaces",
                "{value:?}"
            );
        }
    }

    #[cfg(feature = "_signing")]
    #[test]
    fn secret_keys_must_not_be_empty() {
        assert!(check_not_empty("secret_key", &SecretString::from("s")).is_ok());
        assert_eq!(
            message(check_not_empty("secret_key", &SecretString::from(""))),
            "`secret_key`: must not be empty"
        );
    }

    #[cfg(feature = "_signing")]
    #[test]
    fn endpoints_are_host_names() {
        assert!(check_host_name("endpoint", "dns.example-1.com", "api.example").is_ok());
        for value in ["", "https://api.example", "api.example/v1", "api example"] {
            assert_eq!(
                message(check_host_name("endpoint", value, "api.example")),
                "`endpoint`: must be a host name such as `api.example`",
                "{value:?}"
            );
        }
    }
}
