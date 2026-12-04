//! Standalone challenge servers that the daemon shares between its certificates.

use std::mem;
use std::net::SocketAddr;
use std::sync::Arc;

use lers_proto::ChallengeType;
use lers_solver::{
    AcmeResolvesServerCert, CleanupReaper, Http01Responder, Http01Server, Http01Solver,
    TlsAlpn01Server, TlsAlpn01Solver,
};

use crate::cli_error::CliError;

/// The daemon's standalone HTTP-01 server and TLS-ALPN-01 listener.
///
/// Every certificate that validates through one of them sets up its challenges in the same
/// responder or resolver, so one port serves the challenges of all of them.
#[derive(Debug)]
pub(crate) struct ChallengeServers {
    responder: Http01Responder,
    resolver: Arc<AcmeResolvesServerCert>,
    http01: Option<(SocketAddr, Http01Server)>,
    tls_alpn01: Option<(SocketAddr, TlsAlpn01Server)>,
}

impl ChallengeServers {
    /// Creates the responder and the resolver; no server listens yet.
    pub(crate) fn new() -> Self {
        Self {
            responder: Http01Responder::new(),
            resolver: Arc::new(AcmeResolvesServerCert::standalone()),
            http01: None,
            tls_alpn01: None,
        }
    }

    /// Starts, moves or stops the servers so that each listens on the given address, or not at
    /// all for `None`. A server already listening on its address keeps running. If a server
    /// cannot start, nothing changes.
    pub(crate) async fn listen(
        &mut self,
        http01: Option<SocketAddr>,
        tls_alpn01: Option<SocketAddr>,
    ) -> Result<(), CliError> {
        let new_http01 = match http01 {
            Some(address) if !listens_on(self.http01.as_ref(), address) => {
                Some((address, bind_http01(address, &self.responder).await?))
            }
            _ => None,
        };
        // An error drops the new HTTP-01 server, which stops it at once.
        let new_tls_alpn01 = match tls_alpn01 {
            Some(address) if !listens_on(self.tls_alpn01.as_ref(), address) => Some((
                address,
                bind_tls_alpn01(address, Arc::clone(&self.resolver)).await?,
            )),
            _ => None,
        };
        if (http01.is_none() || new_http01.is_some())
            && let Some((_, old)) = mem::replace(&mut self.http01, new_http01)
        {
            old.shutdown().await;
        }
        if (tls_alpn01.is_none() || new_tls_alpn01.is_some())
            && let Some((_, old)) = mem::replace(&mut self.tls_alpn01, new_tls_alpn01)
        {
            old.shutdown().await;
        }
        Ok(())
    }

    /// Returns the addresses the HTTP-01 server and the TLS-ALPN-01 listener listen on.
    pub(crate) fn addresses(&self) -> (Option<SocketAddr>, Option<SocketAddr>) {
        (
            self.http01.as_ref().map(|(_, server)| server.local_addr()),
            self.tls_alpn01
                .as_ref()
                .map(|(_, server)| server.local_addr()),
        )
    }

    /// Returns a solver that answers HTTP-01 challenges through the shared server.
    pub(crate) fn http01_solver(&self, reaper: &CleanupReaper) -> Http01Solver {
        Http01Solver::new(&self.responder, reaper.clone())
    }

    /// Returns a solver that answers TLS-ALPN-01 challenges through the shared listener.
    pub(crate) fn tls_alpn01_solver(&self, reaper: &CleanupReaper) -> TlsAlpn01Solver {
        TlsAlpn01Solver::new(&self.resolver, reaper.clone())
    }

    /// Stops the servers, letting open connections finish first.
    pub(crate) async fn shutdown(self) {
        if let Some((_, server)) = self.http01 {
            server.shutdown().await;
        }
        if let Some((_, server)) = self.tls_alpn01 {
            server.shutdown().await;
        }
    }
}

/// Starts a standalone HTTP-01 server that answers from `responder`.
pub(crate) async fn bind_http01(
    address: SocketAddr,
    responder: &Http01Responder,
) -> Result<Http01Server, CliError> {
    Http01Server::bind(address, responder.clone())
        .await
        .map_err(|source| CliError::ChallengeServer {
            challenge: ChallengeType::Http01,
            source,
        })
}

/// Starts a standalone TLS-ALPN-01 listener that answers from `resolver`.
pub(crate) async fn bind_tls_alpn01(
    address: SocketAddr,
    resolver: Arc<AcmeResolvesServerCert>,
) -> Result<TlsAlpn01Server, CliError> {
    TlsAlpn01Server::bind(address, resolver)
        .await
        .map_err(|source| CliError::ChallengeServer {
            challenge: ChallengeType::TlsAlpn01,
            source,
        })
}

fn listens_on<S>(server: Option<&(SocketAddr, S)>, address: SocketAddr) -> bool {
    server.is_some_and(|(configured, _)| *configured == address)
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;

    /// Returns a local address that is free right now.
    fn free_address() -> Result<SocketAddr, Box<dyn Error>> {
        Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?)
    }

    #[tokio::test]
    async fn servers_start_move_and_stop_with_the_configuration() -> Result<(), Box<dyn Error>> {
        let mut servers = ChallengeServers::new();
        let http01 = free_address()?;
        servers.listen(Some(http01), None).await?;
        assert_eq!(servers.addresses(), (Some(http01), None));

        // A server whose address is unchanged keeps running.
        let tls_alpn01 = free_address()?;
        servers.listen(Some(http01), Some(tls_alpn01)).await?;
        assert_eq!(servers.addresses(), (Some(http01), Some(tls_alpn01)));

        // When a server cannot start, everything stays as it was.
        let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let error = servers
            .listen(Some(free_address()?), Some(taken.local_addr()?))
            .await
            .err()
            .ok_or("binding a taken port should fail")?;
        assert!(
            matches!(
                error,
                CliError::ChallengeServer {
                    challenge: ChallengeType::TlsAlpn01,
                    ..
                }
            ),
            "{error:?}"
        );
        assert_eq!(servers.addresses(), (Some(http01), Some(tls_alpn01)));

        let moved = free_address()?;
        servers.listen(Some(moved), None).await?;
        assert_eq!(servers.addresses(), (Some(moved), None));
        assert!(
            TcpListener::bind(http01).is_ok(),
            "the old address is released"
        );
        servers.listen(None, None).await?;
        assert_eq!(servers.addresses(), (None, None));
        servers.shutdown().await;
        Ok(())
    }
}
