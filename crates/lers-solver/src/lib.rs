//! `lers-solver`: the ACME challenge solving layer.
//!
//! - [`ChallengeSolver`] sets up challenge resources and returns a [`ChallengeLease`];
//!   [`DynChallengeSolver`] erases the concrete solver type so different solvers can be stored
//!   together.
//! - [`ChallengeLease`] cleans up through `release().await` on the normal path; on cancellation,
//!   `Drop` hands the cleanup to [`CleanupReaper`], so TXT records and challenge certificates
//!   never leak.
//! - [`with_challenge`] wraps "set up -> run scope -> clean up" in a single call; the scope is an
//!   `AsyncFnOnce`.
//! - [`Dns01Solver`] publishes DNS-01 records through a DNS provider. It can follow the CNAME
//!   delegation of `_acme-challenge` names and wait until every authoritative name server of the
//!   zone serves the record.
//! - [`ConcurrencyLimiter`] serializes DNS provider operations according to [`ConcurrencyPolicy`].
//! - [`AcmeResolvesServerCert`] multiplexes TLS-ALPN-01 validation and application traffic on a
//!   single rustls listener.
//! - [`Http01Server`] and [`TlsAlpn01Server`] are standalone validation servers for hosts where
//!   nothing else listens on ports 80 and 443; [`WebrootSolver`] instead writes HTTP-01 challenge
//!   files for an existing web server to serve.

mod acme_resolves_server_cert;
mod challenge_cert_table;
mod challenge_context;
mod challenge_lease;
mod challenge_solver;
mod cleanup_action;
mod cleanup_reaper;
mod concurrency_limiter;
mod dns01_solver;
mod dyn_challenge_solver;
mod http01_responder;
mod http01_server;
mod http01_solver;
mod server_task;
mod solver_error;
mod tls_alpn01_server;
mod tls_alpn01_solver;
mod webroot_solver;
mod with_challenge;

pub use acme_resolves_server_cert::{AcmeResolvesServerCert, alpn_server_config};
pub use challenge_context::ChallengeContext;
pub use challenge_lease::ChallengeLease;
pub use challenge_solver::ChallengeSolver;
pub use cleanup_action::{Cleanup, CleanupAction};
pub use cleanup_reaper::{CleanupReaper, ReaperOptions};
pub use concurrency_limiter::{ConcurrencyLimiter, ConcurrencyPermit};
pub use dns01_solver::Dns01Solver;
pub use dyn_challenge_solver::DynChallengeSolver;
pub use http01_responder::Http01Responder;
pub use http01_server::Http01Server;
pub use http01_solver::Http01Solver;
pub use lers_dns::ConcurrencyPolicy;
pub use solver_error::SolverError;
pub use tls_alpn01_server::TlsAlpn01Server;
pub use tls_alpn01_solver::TlsAlpn01Solver;
pub use webroot_solver::WebrootSolver;
pub use with_challenge::with_challenge;
