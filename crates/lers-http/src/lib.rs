//! `lers-http`: the HTTP transport through which lers talks to ACME servers and DNS provider
//! APIs.
//!
//! - [`HttpTransport`]: sends one request and returns the fully buffered response. Tests of the
//!   ACME client and the DNS providers replace it with a mock, so they need no network.
//! - [`ReqwestTransport`]: the default implementation, reqwest + rustls bound explicitly to the
//!   aws-lc-rs provider, with the [`TrustAnchors`] of each instance.
//!
//! This crate never reads process environment variables; all configuration is passed in
//! explicitly.

mod http_error;
mod http_transport;
mod reqwest_transport;

pub use http_error::{BoxError, HttpError};
pub use http_transport::HttpTransport;
pub use reqwest_transport::{ReqwestTransport, TransportOptions, TrustAnchors};
