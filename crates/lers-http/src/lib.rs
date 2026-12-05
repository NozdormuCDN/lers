//! `lers-http`: the HTTP transport through which lers talks to ACME servers and DNS provider
//! APIs.
//!
//! - [`HttpTransport`]: sends one request and returns the fully buffered response. Tests of the
//!   ACME client and the DNS providers replace it with a mock, so they need no network.
//! - [`ReqwestTransport`]: the default implementation, reqwest + rustls bound explicitly to the
//!   aws-lc-rs provider, with the [`TrustAnchors`] of each instance and an optional [`Proxy`].
//!
//! This crate never reads process environment variables; all configuration is passed in
//! explicitly. In particular, a transport uses a proxy only when its options name one, never
//! because of `HTTPS_PROXY` or similar variables.

mod http_error;
mod http_transport;
mod proxy;
mod reqwest_transport;

pub use http_error::{BoxError, HttpError};
pub use http_transport::HttpTransport;
pub use proxy::Proxy;
pub use reqwest_transport::{ReqwestTransport, TransportOptions, TrustAnchors};
