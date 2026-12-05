use http::{Request, Response};

use crate::http_error::HttpError;

/// HTTP transport used by the ACME client and the DNS providers.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not an HTTP transport for lers",
    label = "an HTTP transport is required here",
    note = "implement `send`, which returns the response with its whole body",
    note = "the default transport is `ReqwestTransport`, built on rustls with aws-lc-rs"
)]
pub trait HttpTransport: Send + Sync {
    /// Sends a request and returns the response with its whole body.
    fn send(
        &self,
        request: Request<Vec<u8>>,
    ) -> impl Future<Output = Result<Response<Vec<u8>>, HttpError>> + Send;
}
