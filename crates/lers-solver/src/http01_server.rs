use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::header::{ALLOW, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};

use crate::http01_responder::Http01Responder;
use crate::server_task::ServerTask;
use crate::solver_error::SolverError;

/// Time a client gets to send the complete request head.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on the lifetime of one connection.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
/// Read buffer limit, which bounds the size of the request head (hyper's minimum is 8 KiB).
const MAX_BUF_SIZE: usize = 16 * 1024;

/// Standalone HTTP-01 server that answers ACME validation requests from an [`Http01Responder`].
///
/// It answers `GET` and `HEAD` requests for `/.well-known/acme-challenge/<token>` with the key
/// authorization while the token is set up, and everything else with 404. Use it where nothing
/// else listens on port 80, together with an [`Http01Solver`](crate::Http01Solver) that writes into
/// the same responder.
///
/// A slow or hostile client cannot hold it. The request head must arrive within 10 seconds and fit
/// in 16 KiB. Each connection carries one request and lives at most 30 seconds. At most 256
/// connections are served at once.
///
/// Dropping the server stops it immediately; [`shutdown`](Self::shutdown) lets open connections
/// finish first.
#[derive(Debug)]
pub struct Http01Server {
    task: ServerTask,
}

impl Http01Server {
    /// Starts serving on `address`.
    ///
    /// # Errors
    ///
    /// Returns [`SolverError::Bind`] if the address cannot be bound, for example because it is in
    /// use or because the port needs privileges.
    pub async fn bind(
        address: SocketAddr,
        responder: Http01Responder,
    ) -> Result<Self, SolverError> {
        let bind_error = |source| SolverError::Bind { address, source };
        let listener = TcpListener::bind(address).await.map_err(bind_error)?;
        let task = ServerTask::spawn(listener, move |stream| {
            serve_connection(stream, responder.clone())
        })
        .map_err(bind_error)?;
        Ok(Self { task })
    }

    /// Returns the address the server listens on, including the port chosen by the system when
    /// it was bound to port 0.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.task.local_addr()
    }

    /// Stops accepting connections and waits a few seconds at most for open ones to finish.
    pub async fn shutdown(mut self) {
        self.task.shutdown().await;
    }
}

async fn serve_connection(stream: TcpStream, responder: Http01Responder) {
    let service = service_fn(move |request: Request<Incoming>| {
        let response = respond(&responder, &request);
        async move { Ok::<_, Infallible>(response) }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .keep_alive(false)
        .max_buf_size(MAX_BUF_SIZE);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    match tokio::time::timeout(CONNECTION_TIMEOUT, connection).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::debug!(%error, "HTTP-01 connection failed"),
        Err(_) => tracing::debug!("HTTP-01 connection timed out"),
    }
}

fn respond(responder: &Http01Responder, request: &Request<Incoming>) -> Response<Full<Bytes>> {
    let Some(key_authorization) = responder.respond(request.uri().path()) else {
        return empty(StatusCode::NOT_FOUND);
    };
    if *request.method() != Method::GET && *request.method() != Method::HEAD {
        let mut response = empty(StatusCode::METHOD_NOT_ALLOWED);
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }
    let mut response = Response::new(Full::new(Bytes::from(
        key_authorization.as_str().to_owned(),
    )));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    response
}

fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}
