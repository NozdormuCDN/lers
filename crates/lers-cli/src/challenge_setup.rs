//! Challenge solvers and standalone validation servers for `lers cert issue`.

use std::fmt::{self, Display, Formatter};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use lers_core::SolverSet;
use lers_dns::DynDnsProvider;
use lers_proto::ChallengeType;
use lers_solver::{
    AcmeResolvesServerCert, CleanupReaper, Dns01Solver, Http01Responder, Http01Server,
    Http01Solver, ReaperOptions, TlsAlpn01Server, TlsAlpn01Solver, WebrootSolver,
};

use crate::cli_error::CliError;

/// Default address of the standalone HTTP-01 server: port 80 on every address. Where the system
/// allows dual-stack sockets, as Linux and macOS do by default, this covers IPv4 too.
pub(crate) const DEFAULT_HTTP_LISTEN: SocketAddr =
    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 80);
/// Default address of the standalone TLS-ALPN-01 listener: port 443 on every address.
pub(crate) const DEFAULT_ALPN_LISTEN: SocketAddr =
    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443);

/// How the challenges are answered.
#[derive(Debug)]
pub(crate) enum ChallengeMethod {
    /// HTTP-01 from a standalone server on this address.
    HttpListen(SocketAddr),
    /// HTTP-01 through files under an existing web server's document root.
    Webroot(PathBuf),
    /// TLS-ALPN-01 from a standalone listener on this address.
    AlpnListen(SocketAddr),
    /// DNS-01 through this provider.
    Dns(DynDnsProvider),
}

impl Display for ChallengeMethod {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpListen(address) => write!(f, "http-01, listening on {address}"),
            Self::Webroot(path) => write!(f, "http-01, files under {}", path.display()),
            Self::AlpnListen(address) => write!(f, "tls-alpn-01, listening on {address}"),
            Self::Dns(provider) => write!(f, "dns-01, DNS provider {}", provider.name()),
        }
    }
}

/// Running challenge infrastructure: the cleanup reaper and the standalone server, if any.
#[derive(Debug)]
pub(crate) struct ChallengeSetup {
    reaper: CleanupReaper,
    server: Option<StandaloneServer>,
}

#[derive(Debug)]
enum StandaloneServer {
    Http(Http01Server),
    Alpn(TlsAlpn01Server),
}

impl ChallengeSetup {
    /// Starts the server the method needs and returns the solvers that answer through it.
    pub(crate) async fn start(method: ChallengeMethod) -> Result<(Self, SolverSet), CliError> {
        let reaper = CleanupReaper::spawn(ReaperOptions::default());
        let (server, solvers) = match method {
            ChallengeMethod::HttpListen(address) => {
                let responder = Http01Responder::new();
                let server = Http01Server::bind(address, responder.clone())
                    .await
                    .map_err(|source| CliError::ChallengeServer {
                        challenge: ChallengeType::Http01,
                        source,
                    })?;
                let solvers =
                    SolverSet::new().with_solver(Http01Solver::new(&responder, reaper.clone()));
                (Some(StandaloneServer::Http(server)), solvers)
            }
            ChallengeMethod::Webroot(path) => (
                None,
                SolverSet::new().with_solver(WebrootSolver::new(path, reaper.clone())),
            ),
            ChallengeMethod::AlpnListen(address) => {
                let resolver = Arc::new(AcmeResolvesServerCert::standalone());
                let server = TlsAlpn01Server::bind(address, Arc::clone(&resolver))
                    .await
                    .map_err(|source| CliError::ChallengeServer {
                        challenge: ChallengeType::TlsAlpn01,
                        source,
                    })?;
                let solvers =
                    SolverSet::new().with_solver(TlsAlpn01Solver::new(&resolver, reaper.clone()));
                (Some(StandaloneServer::Alpn(server)), solvers)
            }
            ChallengeMethod::Dns(provider) => (
                None,
                SolverSet::new().with_solver(Dns01Solver::new(provider, reaper.clone())),
            ),
        };
        Ok((Self { reaper, server }, solvers))
    }

    /// Stops the server and waits until every challenge has been cleaned up.
    pub(crate) async fn shutdown(self) {
        match self.server {
            Some(StandaloneServer::Http(server)) => server.shutdown().await,
            Some(StandaloneServer::Alpn(server)) => server.shutdown().await,
            None => {}
        }
        self.reaper.flush().await;
    }
}
