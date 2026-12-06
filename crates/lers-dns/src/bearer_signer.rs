//! `Authorization: Bearer`, for APIs that take an API token, such as Cloudflare API v4.

use http::HeaderValue;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

/// Whether `token` can be sent as a bearer token: visible ASCII characters without spaces.
pub(crate) fn is_valid_token(token: &SecretString) -> bool {
    let token = token.expose_secret();
    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Returns the value of an `Authorization` header that sends `token`, marked sensitive so that
/// it is never logged.
///
/// # Errors
///
/// Returns an error if `token` holds a character that a header value cannot hold; tokens that
/// pass [`is_valid_token`] never do.
pub(crate) fn authorization(token: &SecretString) -> Result<HeaderValue, http::Error> {
    let bearer = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
    let mut value = HeaderValue::from_str(&bearer).map_err(http::Error::from)?;
    value.set_sensitive(true);
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_sent_in_a_sensitive_header() {
        let token = SecretString::from("Gc4T-token_1");
        assert!(is_valid_token(&token));
        let value = authorization(&token).expect("a valid token makes a header");
        assert_eq!(value, "Bearer Gc4T-token_1");
        assert!(value.is_sensitive());
    }

    #[test]
    fn tokens_with_spaces_or_control_characters_are_invalid() {
        for token in ["", "two words", "line\nbreak", "tab\t"] {
            assert!(!is_valid_token(&SecretString::from(token)), "{token:?}");
        }
        assert!(authorization(&SecretString::from("line\nbreak")).is_err());
    }
}
