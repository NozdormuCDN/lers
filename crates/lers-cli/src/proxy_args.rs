//! The proxy of the HTTP requests to the CA and to the DNS provider APIs.

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use lers_core::{HttpError, Proxy};
use secrecy::SecretString;
use url::Url;
use zeroize::Zeroizing;

use crate::cli_error::CliError;

/// Proxy options of the commands that send HTTP requests.
#[derive(Clone, Debug, Default, Args)]
pub(crate) struct ProxyArgs {
    /// Send the HTTP requests to the CA and to the DNS provider's API through this proxy: an
    /// http:// or https:// URL, such as `http://proxy.example:3128`
    ///
    /// Requests to https URLs go through a CONNECT tunnel, so TLS stays end to end. Without this
    /// option, lers connects directly: it ignores environment variables such as `HTTPS_PROXY`.
    #[arg(long, value_name = "URL")]
    proxy: Option<Url>,
    /// User name for the proxy's basic authentication
    #[arg(
        long,
        value_name = "USER",
        requires = "proxy",
        requires = "proxy_password_file"
    )]
    proxy_user: Option<String>,
    /// File holding the password for the proxy's basic authentication; a final line break is
    /// ignored
    ///
    /// The password is read from a file rather than passed as an argument, so it never shows up
    /// in the process list.
    #[arg(long, value_name = "FILE", requires = "proxy_user")]
    proxy_password_file: Option<PathBuf>,
}

impl ProxyArgs {
    /// Builds the proxy, reading its password file; `None` without `--proxy`.
    pub(crate) fn proxy(&self) -> Result<Option<Proxy>, CliError> {
        let Some(url) = &self.proxy else {
            return Ok(None);
        };
        let credentials = self
            .proxy_user
            .as_deref()
            .zip(self.proxy_password_file.as_deref());
        build_proxy(url, credentials).map(Some)
    }
}

/// Builds a proxy from its URL and, for basic authentication, its user name and the file that
/// holds its password.
pub(crate) fn build_proxy(
    url: &Url,
    credentials: Option<(&str, &Path)>,
) -> Result<Proxy, CliError> {
    let proxy = Proxy::new(url.clone()).map_err(proxy_error)?;
    match credentials {
        None => Ok(proxy),
        Some((username, password_file)) => proxy
            .with_basic_auth(username, read_password(password_file)?)
            .map_err(proxy_error),
    }
}

/// Reads a proxy password file without its final line break. The buffer is zeroized on drop.
fn read_password(path: &Path) -> Result<SecretString, CliError> {
    let text = Zeroizing::new(
        fs::read_to_string(path).map_err(|source| CliError::ReadFile {
            path: path.to_owned(),
            source,
        })?,
    );
    let password = match text.strip_suffix('\n') {
        Some(line) => line.strip_suffix('\r').unwrap_or(line),
        None => text.as_str(),
    };
    Ok(SecretString::from(password))
}

fn proxy_error(error: HttpError) -> CliError {
    match error {
        HttpError::InvalidProxy { reason } => CliError::InvalidProxy { reason },
        error => CliError::Http(error),
    }
}
