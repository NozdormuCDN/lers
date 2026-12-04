use std::io;
use std::time::Duration;

use lers_proto::ProtoError;
use thiserror::Error;

use crate::config_error::ConfigError;

/// Errors returned by DNS providers, the registry and the resolver.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DnsError {
    /// A provider's present/cleanup operation failed.
    #[error("DNS provider `{provider}` operation failed: {message}")]
    Provider {
        /// Provider kind name.
        provider: String,
        /// Description of the failure.
        message: String,
    },
    /// A provider operation timed out.
    #[error("DNS provider `{provider}` did not finish within {timeout:?}")]
    Timeout {
        /// Provider kind name.
        provider: String,
        /// Timeout duration.
        timeout: Duration,
    },
    /// The external process could not be spawned or waited on.
    #[error("DNS provider `{provider}` could not run the external command")]
    Process {
        /// Provider kind name.
        provider: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// No provider of this kind is registered.
    #[error("unregistered DNS provider kind `{kind}`")]
    UnknownProvider {
        /// Requested provider kind.
        kind: String,
    },
    /// The provider configuration does not fit the provider's `Config` type or holds an invalid
    /// value.
    #[error("invalid configuration for DNS provider `{kind}`")]
    InvalidConfig {
        /// Provider kind.
        kind: String,
        /// What is wrong, and with which setting. Boxed to keep `DnsError` small.
        #[source]
        source: Box<ConfigError>,
    },
    /// A DNS query failed.
    #[error("failed to resolve `{name}`: {message}")]
    Resolve {
        /// Name that was queried.
        name: String,
        /// Description of the failure.
        message: String,
    },
    /// A protocol primitive is invalid.
    #[error(transparent)]
    Proto(#[from] ProtoError),
}
