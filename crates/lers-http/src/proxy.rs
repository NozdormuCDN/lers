use std::fmt;

use secrecy::{ExposeSecret, SecretString};
use url::Url;

use crate::http_error::HttpError;

/// An HTTP proxy that a [`ReqwestTransport`](crate::ReqwestTransport) sends every request
/// through.
///
/// The proxy is reached over plain HTTP (`http://`) or over TLS (`https://`); the certificate of
/// an `https` proxy is checked against the transport's trust anchors. Requests to `https` URLs go
/// through a `CONNECT` tunnel, so TLS stays end to end between lers and the server and the proxy
/// sees only the host name and port. Requests to `http` URLs are forwarded by the proxy.
///
/// The credentials of basic authentication are kept apart from the URL, so that the URL can be
/// shown and logged. `Debug` shows the user name but never the password.
#[derive(Clone)]
pub struct Proxy {
    url: Url,
    credentials: Option<Credentials>,
}

/// Credentials of HTTP basic authentication (RFC 7617).
#[derive(Clone)]
struct Credentials {
    username: String,
    password: SecretString,
}

impl Proxy {
    /// Creates a proxy without authentication from its URL, such as
    /// `http://proxy.example:3128`.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::InvalidProxy`] if the scheme is not `http` or `https`, or if the URL
    /// contains credentials, a path, a query or a fragment.
    pub fn new(url: Url) -> Result<Self, HttpError> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(invalid("the scheme must be http or https"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid(
                "the URL must not contain credentials; pass them separately",
            ));
        }
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(invalid("the URL must not have a path, query or fragment"));
        }
        Ok(Self {
            url,
            credentials: None,
        })
    }

    /// Authenticates to the proxy with HTTP basic authentication (RFC 7617).
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::InvalidProxy`] if the user name contains a colon or a control
    /// character, or the password contains a control character, which basic authentication
    /// does not allow.
    pub fn with_basic_auth(
        mut self,
        username: impl Into<String>,
        password: SecretString,
    ) -> Result<Self, HttpError> {
        let username = username.into();
        if username
            .chars()
            .any(|char| char == ':' || char.is_control())
        {
            return Err(invalid(
                "the user name must not contain a colon or control characters",
            ));
        }
        if password.expose_secret().chars().any(char::is_control) {
            return Err(invalid("the password must not contain control characters"));
        }
        self.credentials = Some(Credentials { username, password });
        Ok(self)
    }

    /// Returns the proxy's URL.
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Returns the user name of basic authentication, if the proxy has credentials.
    #[must_use]
    pub fn username(&self) -> Option<&str> {
        self.credentials
            .as_ref()
            .map(|credentials| credentials.username.as_str())
    }

    /// Converts the proxy into reqwest's, which intercepts the requests to every URL.
    pub(crate) fn to_reqwest(&self) -> Result<reqwest::Proxy, reqwest::Error> {
        let proxy = reqwest::Proxy::all(self.url.as_str())?;
        Ok(match &self.credentials {
            Some(credentials) => {
                proxy.basic_auth(&credentials.username, credentials.password.expose_secret())
            }
            None => proxy,
        })
    }
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy")
            .field("url", &self.url.as_str())
            .field("username", &self.username())
            .field("password", &self.credentials.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

fn invalid(reason: &'static str) -> HttpError {
    HttpError::InvalidProxy { reason }
}
