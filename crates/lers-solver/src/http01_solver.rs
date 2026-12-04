use std::future;

use lers_proto::ChallengeType;

use crate::challenge_context::ChallengeContext;
use crate::challenge_lease::ChallengeLease;
use crate::challenge_solver::ChallengeSolver;
use crate::cleanup_action::{Cleanup, CleanupAction};
use crate::cleanup_reaper::CleanupReaper;
use crate::http01_responder::Http01Responder;
use crate::solver_error::SolverError;

/// HTTP-01 solver that writes key authorizations into [`Http01Responder`].
#[derive(Clone, Debug)]
pub struct Http01Solver {
    responder: Http01Responder,
    reaper: CleanupReaper,
}

impl Http01Solver {
    /// Creates a solver that writes into `responder`.
    #[must_use]
    pub fn new(responder: &Http01Responder, reaper: CleanupReaper) -> Self {
        Self {
            responder: responder.clone(),
            reaper,
        }
    }

    fn arm(&self, challenge: &ChallengeContext) -> Result<ChallengeLease, SolverError> {
        if challenge.subject().is_wildcard() {
            return Err(SolverError::UnsupportedSubject {
                challenge: "http-01",
                subject: challenge.subject().to_string(),
            });
        }
        let token = challenge.token().as_str().to_owned();
        let lease = ChallengeLease::new(
            CleanupAction::new(TokenCleanup {
                responder: self.responder.clone(),
                token: token.clone(),
            }),
            self.reaper.clone(),
        );
        self.responder
            .insert(token, challenge.key_authorization().clone())?;
        Ok(lease)
    }
}

impl ChallengeSolver for Http01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Http01
    }

    fn present(
        &self,
        challenge: &ChallengeContext,
    ) -> impl Future<Output = Result<ChallengeLease, SolverError>> + Send {
        // Setup only modifies the in-memory response table, leaving no intermediate state for
        // cancellation to interrupt.
        future::ready(self.arm(challenge))
    }
}

#[derive(Debug)]
struct TokenCleanup {
    responder: Http01Responder,
    token: String,
}

impl Cleanup for TokenCleanup {
    fn cleanup(self) -> impl Future<Output = Result<(), SolverError>> + Send {
        future::ready(self.responder.remove(&self.token))
    }
}
