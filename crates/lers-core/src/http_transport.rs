use http::{Request, Response};

use crate::core_error::CoreError;

/// HTTP transport used by the ACME client.
#[diagnostic::on_unimplemented(
    message = "`{Self}` 没有实现 `lers_core::HttpTransport` / `{Self}` is not an HTTP transport for lers",
    label = "这里需要 HTTP 传输层 / an HTTP transport is required here",
    note = "实现 `send`：发送请求并返回完整读取的响应体 / implement `send`, returning the fully buffered response",
    note = "默认实现是 `ReqwestTransport`（rustls + aws-lc-rs）/ the default transport is `ReqwestTransport`"
)]
pub trait HttpTransport: Send + Sync {
    /// Sends a request.
    fn send(
        &self,
        request: Request<Vec<u8>>,
    ) -> impl Future<Output = Result<Response<Vec<u8>>, CoreError>> + Send;
}
