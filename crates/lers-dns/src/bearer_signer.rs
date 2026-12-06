//! Requests to JSON APIs that take an API token in `Authorization: Bearer`, such as Cloudflare
//! API v4.

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::cloud_api::sensitive_header;
use crate::vendor_error::VendorError;

/// Builds the request `method uri` to a JSON API: it accepts JSON, carries `body` as JSON if
/// there is one, and sends `token` in an `Authorization: Bearer` header that is marked sensitive,
/// so that it is never logged.
///
/// # Errors
///
/// Returns [`VendorError::InvalidRequest`] if `uri` is not a URI, or if `token` holds a character
/// that a header value cannot hold; tokens that pass
/// [`check_header_value`](crate::cloud_settings::check_header_value) never do.
pub(crate) fn json_request(
    method: &Method,
    uri: &str,
    token: &SecretString,
    body: Option<&[u8]>,
) -> Result<Request<Vec<u8>>, VendorError> {
    let bearer = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header(ACCEPT, "application/json")
        .header(AUTHORIZATION, sensitive_header(&bearer)?);
    if body.is_some() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    Ok(builder.body(body.map(<[u8]>::to_vec).unwrap_or_default())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_sent_in_a_sensitive_header() {
        let token = SecretString::from("Gc4T-token_1");

        let request = json_request(&Method::GET, "https://api.example/v1/zones", &token, None)
            .expect("a valid token makes a request");

        assert_eq!(request.method(), Method::GET);
        assert_eq!(request.uri(), "https://api.example/v1/zones");
        let headers = request.headers();
        assert_eq!(headers[ACCEPT], "application/json");
        assert_eq!(headers[AUTHORIZATION], "Bearer Gc4T-token_1");
        assert!(headers[AUTHORIZATION].is_sensitive());
        assert!(!headers.contains_key(CONTENT_TYPE));
        assert_eq!(request.body(), &Vec::<u8>::new());
    }

    #[test]
    fn bodies_are_sent_as_json() {
        let token = SecretString::from("token");

        let request = json_request(
            &Method::POST,
            "https://api.example/v1/records",
            &token,
            Some(br#"{"type":"TXT"}"#),
        )
        .expect("the request must build");

        assert_eq!(request.headers()[CONTENT_TYPE], "application/json");
        assert_eq!(request.body(), br#"{"type":"TXT"}"#);
    }

    #[test]
    fn tokens_with_control_characters_make_no_request() {
        let token = SecretString::from("line\nbreak");
        let result = json_request(&Method::GET, "https://api.example/", &token, None);
        assert!(
            matches!(result, Err(VendorError::InvalidRequest(_))),
            "{result:?}"
        );
    }
}
