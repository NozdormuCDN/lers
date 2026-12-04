use std::fmt::{self, Debug, Formatter};
use std::future;
use std::sync::Arc;

use lers_proto::ChallengeType;
use rustls::sign::CertifiedKey;

use crate::acme_resolves_server_cert::{self, AcmeResolvesServerCert};
use crate::challenge_cert_table::ChallengeCertTable;
use crate::challenge_context::ChallengeContext;
use crate::challenge_lease::ChallengeLease;
use crate::challenge_solver::ChallengeSolver;
use crate::cleanup_action::{Cleanup, CleanupAction};
use crate::cleanup_reaper::CleanupReaper;
use crate::solver_error::SolverError;

/// TLS-ALPN-01 solver that writes challenge certificates into [`AcmeResolvesServerCert`].
#[derive(Clone, Debug)]
pub struct TlsAlpn01Solver {
    challenges: ChallengeCertTable,
    reaper: CleanupReaper,
}

impl TlsAlpn01Solver {
    /// Creates a solver that writes into the challenge table of `resolver`.
    #[must_use]
    pub fn new(resolver: &AcmeResolvesServerCert, reaper: CleanupReaper) -> Self {
        Self {
            challenges: resolver.challenge_table(),
            reaper,
        }
    }

    fn arm(&self, challenge: &ChallengeContext) -> Result<ChallengeLease, SolverError> {
        let subject = challenge.subject();
        let Some(server_name) = acme_resolves_server_cert::server_name_for(subject) else {
            return Err(SolverError::UnsupportedSubject {
                challenge: "tls-alpn-01",
                subject: subject.to_string(),
            });
        };
        let certified_key = Arc::new(lers_crypto::build_tls_alpn_01_cert(
            subject,
            challenge.tls_alpn01_digest(),
        )?);
        let lease = ChallengeLease::new(
            CleanupAction::new(ChallengeCertCleanup {
                challenges: self.challenges.clone(),
                server_name: server_name.clone(),
                certified_key: Arc::clone(&certified_key),
            }),
            self.reaper.clone(),
        );
        self.challenges.insert(server_name, certified_key)?;
        Ok(lease)
    }
}

impl ChallengeSolver for TlsAlpn01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::TlsAlpn01
    }

    fn present(
        &self,
        challenge: &ChallengeContext,
    ) -> impl Future<Output = Result<ChallengeLease, SolverError>> + Send {
        // Setup only modifies the in-memory challenge table, leaving no intermediate state for
        // cancellation to interrupt.
        future::ready(self.arm(challenge))
    }
}

struct ChallengeCertCleanup {
    challenges: ChallengeCertTable,
    server_name: String,
    certified_key: Arc<CertifiedKey>,
}

impl Cleanup for ChallengeCertCleanup {
    fn cleanup(self) -> impl Future<Output = Result<(), SolverError>> + Send {
        future::ready(
            self.challenges
                .remove(&self.server_name, &self.certified_key),
        )
    }
}

impl Debug for ChallengeCertCleanup {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChallengeCertCleanup")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}
