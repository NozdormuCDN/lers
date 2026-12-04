//! Accept loop shared by the standalone challenge servers.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

/// Maximum number of connections served at the same time; further clients wait in the listen
/// backlog.
const MAX_CONNECTIONS: usize = 256;
/// Pause after a failed `accept`, for example when the process has run out of file descriptors,
/// which would otherwise make the loop spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
/// Time open connections get to finish after a shutdown request.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Running accept loop of a standalone challenge server.
///
/// Dropping it aborts the loop and every open connection.
#[derive(Debug)]
pub(crate) struct ServerTask {
    local_addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ServerTask {
    /// Accepts connections on `listener` and serves each one with `serve` on its own task.
    pub(crate) fn spawn<S, F>(listener: TcpListener, serve: S) -> io::Result<Self>
    where
        S: Fn(TcpStream) -> F + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let local_addr = listener.local_addr()?;
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(accept_loop(listener, serve, stopped));
        Ok(Self {
            local_addr,
            stop,
            task,
        })
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting connections, then waits for open ones to finish, aborting those still
    /// open after the grace period.
    pub(crate) async fn shutdown(&mut self) {
        self.stop.send_replace(true);
        if let Err(error) = (&mut self.task).await
            && error.is_panic()
        {
            tracing::warn!(%error, "challenge server task panicked");
        }
    }
}

impl Drop for ServerTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn accept_loop<S, F>(listener: TcpListener, serve: S, mut stopped: watch::Receiver<bool>)
where
    S: Fn(TcpStream) -> F,
    F: Future<Output = ()> + Send + 'static,
{
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        // Collect finished connections so the set does not grow without bound.
        while connections.try_join_next().is_some() {}
        let permit = tokio::select! {
            biased;
            _ = stopped.wait_for(|stop| *stop) => break,
            permit = Arc::clone(&permits).acquire_owned() => match permit {
                Ok(permit) => permit,
                // The semaphore is never closed.
                Err(_) => break,
            },
        };
        let accepted = tokio::select! {
            biased;
            _ = stopped.wait_for(|stop| *stop) => break,
            accepted = listener.accept() => accepted,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "failed to accept a connection");
                drop(permit);
                tokio::select! {
                    biased;
                    _ = stopped.wait_for(|stop| *stop) => break,
                    () = tokio::time::sleep(ACCEPT_BACKOFF) => continue,
                }
            }
        };
        let connection = serve(stream);
        connections.spawn(async move {
            connection.await;
            drop(permit);
        });
    }

    drop(listener);
    let drain = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(SHUTDOWN_GRACE, drain).await.is_err() {
        tracing::debug!(
            open = connections.len(),
            "aborting connections still open after the shutdown grace period"
        );
    }
}
