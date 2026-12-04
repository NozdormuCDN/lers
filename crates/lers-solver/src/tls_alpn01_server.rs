use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::acme_resolves_server_cert::{AcmeResolvesServerCert, alpn_server_config};
use crate::server_task::ServerTask;
use crate::solver_error::SolverError;

/// Time a client gets to complete the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time allowed for sending `close_notify` after the handshake.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Standalone TLS-ALPN-01 listener that completes validation handshakes with the challenge
/// certificates of an [`AcmeResolvesServerCert`].
///
/// Only handshakes that offer `acme-tls/1` as their sole protocol get a certificate. Once the
/// handshake completes, the listener sends `close_notify` and closes the connection; the
/// validator does not send application data either (RFC 8737 §3). Use it where nothing else
/// listens on port 443, together with a [`TlsAlpn01Solver`](crate::TlsAlpn01Solver) built from the
/// same resolver, usually [`AcmeResolvesServerCert::standalone`]. To validate on a port that also
/// serves applications, put [`alpn_server_config`] into the application's listener instead.
///
/// Handshakes must complete within 10 seconds, and at most 256 connections are served at once.
///
/// Dropping the listener stops it immediately; [`shutdown`](Self::shutdown) lets open handshakes
/// finish first.
#[derive(Debug)]
pub struct TlsAlpn01Server {
    task: ServerTask,
}

impl TlsAlpn01Server {
    /// Starts listening on `address`.
    ///
    /// # Errors
    ///
    /// Returns [`SolverError::Bind`] if the address cannot be bound, for example because it is in
    /// use or because the port needs privileges, and [`SolverError::Tls`] if rustls rejects the
    /// configuration.
    pub async fn bind(
        address: SocketAddr,
        resolver: Arc<AcmeResolvesServerCert>,
    ) -> Result<Self, SolverError> {
        let acceptor = TlsAcceptor::from(Arc::new(alpn_server_config(resolver, &[])?));
        let bind_error = |source| SolverError::Bind { address, source };
        let listener = TcpListener::bind(address).await.map_err(bind_error)?;
        let task = ServerTask::spawn(listener, move |stream| handshake(acceptor.clone(), stream))
            .map_err(bind_error)?;
        Ok(Self { task })
    }

    /// Returns the address the listener is bound to, including the port chosen by the system
    /// when it was bound to port 0.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.task.local_addr()
    }

    /// Stops accepting connections and waits a few seconds at most for open handshakes to finish.
    pub async fn shutdown(mut self) {
        self.task.shutdown().await;
    }
}

async fn handshake(acceptor: TlsAcceptor, stream: TcpStream) {
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(mut connection)) => {
            if let Ok(Err(error)) = tokio::time::timeout(CLOSE_TIMEOUT, connection.shutdown()).await
            {
                tracing::debug!(%error, "failed to close a TLS-ALPN-01 connection");
            }
        }
        Ok(Err(error)) => tracing::debug!(%error, "TLS-ALPN-01 handshake failed"),
        Err(_) => tracing::debug!("TLS-ALPN-01 handshake timed out"),
    }
}
