//! Challenge solvers and standalone validation servers for `lers cert issue` and
//! `lers cert renew`.

use std::fmt::{self, Display, Formatter};
use std::future;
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
use tokio::signal::unix::{self, SignalKind};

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

/// Challenge infrastructure of one command: the cleanup reaper and the standalone server, if the
/// method needs one.
#[derive(Debug)]
pub(crate) struct ChallengeSetup {
    reaper: CleanupReaper,
    listener: Option<Listener>,
    server: Option<StandaloneServer>,
}

/// A standalone server that is not running yet.
#[derive(Debug)]
enum Listener {
    Http {
        address: SocketAddr,
        responder: Http01Responder,
    },
    Alpn {
        address: SocketAddr,
        resolver: Arc<AcmeResolvesServerCert>,
    },
}

#[derive(Debug)]
enum StandaloneServer {
    Http(Http01Server),
    Alpn(TlsAlpn01Server),
}

impl ChallengeSetup {
    /// Prepares the solvers for the method. A standalone server they answer through does not
    /// listen before [`start`](Self::start), so commands that may issue nothing bind no port.
    pub(crate) fn new(method: ChallengeMethod) -> (Self, SolverSet) {
        let reaper = CleanupReaper::spawn(ReaperOptions::default());
        let (listener, solvers) = match method {
            ChallengeMethod::HttpListen(address) => {
                let responder = Http01Responder::new();
                let solvers =
                    SolverSet::new().with_solver(Http01Solver::new(&responder, reaper.clone()));
                (Some(Listener::Http { address, responder }), solvers)
            }
            ChallengeMethod::Webroot(path) => (
                None,
                SolverSet::new().with_solver(WebrootSolver::new(path, reaper.clone())),
            ),
            ChallengeMethod::AlpnListen(address) => {
                let resolver = Arc::new(AcmeResolvesServerCert::standalone());
                let solvers =
                    SolverSet::new().with_solver(TlsAlpn01Solver::new(&resolver, reaper.clone()));
                (Some(Listener::Alpn { address, resolver }), solvers)
            }
            ChallengeMethod::Dns(provider) => (
                None,
                SolverSet::new().with_solver(Dns01Solver::new(provider, reaper.clone())),
            ),
        };
        let setup = Self {
            reaper,
            listener,
            server: None,
        };
        (setup, solvers)
    }

    /// Starts the standalone server, if the method needs one.
    pub(crate) async fn start(&mut self) -> Result<(), CliError> {
        self.server = match self.listener.take() {
            Some(Listener::Http { address, responder }) => Some(StandaloneServer::Http(
                Http01Server::bind(address, responder)
                    .await
                    .map_err(|source| CliError::ChallengeServer {
                        challenge: ChallengeType::Http01,
                        source,
                    })?,
            )),
            Some(Listener::Alpn { address, resolver }) => Some(StandaloneServer::Alpn(
                TlsAlpn01Server::bind(address, resolver)
                    .await
                    .map_err(|source| CliError::ChallengeServer {
                        challenge: ChallengeType::TlsAlpn01,
                        source,
                    })?,
            )),
            None => return Ok(()),
        };
        Ok(())
    }

    /// Runs `work`, then stops the server and waits until every challenge has been cleaned up.
    ///
    /// A signal cancels `work`: dropping an unfinished issuance hands the challenges set up so far
    /// to the reaper, whose cleanup is still awaited. A second signal skips the cleanup.
    pub(crate) async fn run<T>(
        self,
        work: impl Future<Output = Result<T, CliError>>,
    ) -> Result<T, CliError> {
        let result = tokio::select! {
            result = work => result,
            () = interrupted() => {
                tracing::warn!("interrupted; cleaning up the challenges");
                Err(CliError::Interrupted)
            }
        };
        tokio::select! {
            () = self.shutdown() => {}
            () = interrupted() => {
                tracing::warn!("interrupted again; leaving the challenges as they are");
            }
        }
        result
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

/// Resolves when SIGINT, SIGTERM or SIGHUP arrives. A signal whose handler cannot be installed
/// keeps its default action.
async fn interrupted() {
    async fn wait(kind: SignalKind) {
        match unix::signal(kind) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::warn!(%error, "cannot handle a signal; it would skip the challenge cleanup");
                future::pending::<()>().await;
            }
        }
    }
    tokio::select! {
        () = wait(SignalKind::interrupt()) => {}
        () = wait(SignalKind::terminate()) => {}
        () = wait(SignalKind::hangup()) => {}
    }
}
