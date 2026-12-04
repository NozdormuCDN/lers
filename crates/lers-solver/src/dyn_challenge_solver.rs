use std::any;
use std::fmt::{self, Debug, Formatter};
use std::pin::Pin;
use std::sync::Arc;

use lers_proto::ChallengeType;

use crate::challenge_context::ChallengeContext;
use crate::challenge_lease::ChallengeLease;
use crate::challenge_solver::ChallengeSolver;
use crate::solver_error::SolverError;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Object-safe version of [`ChallengeSolver`], visible only within this crate.
trait ErasedChallengeSolver: Send + Sync {
    fn challenge_type(&self) -> ChallengeType;
    fn type_name(&self) -> &'static str;
    fn present<'a>(
        &'a self,
        challenge: &'a ChallengeContext,
    ) -> BoxFuture<'a, Result<ChallengeLease, SolverError>>;
}

impl<S: ChallengeSolver> ErasedChallengeSolver for S {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeSolver::challenge_type(self)
    }

    fn type_name(&self) -> &'static str {
        any::type_name::<S>()
    }

    fn present<'a>(
        &'a self,
        challenge: &'a ChallengeContext,
    ) -> BoxFuture<'a, Result<ChallengeLease, SolverError>> {
        Box::pin(ChallengeSolver::present(self, challenge))
    }
}

/// Type-erased challenge solver handle.
///
/// [`ChallengeSolver`] returns `impl Future` and so cannot be used as a trait object; this handle
/// erases the concrete type, so solvers for different challenge types can be stored together.
/// Cloning only bumps a reference count.
#[derive(Clone)]
pub struct DynChallengeSolver(Arc<dyn ErasedChallengeSolver>);

impl DynChallengeSolver {
    /// Erases the concrete solver type.
    #[must_use]
    pub fn new<S: ChallengeSolver + 'static>(solver: S) -> Self {
        Self(Arc::new(solver))
    }
}

impl ChallengeSolver for DynChallengeSolver {
    fn challenge_type(&self) -> ChallengeType {
        self.0.challenge_type()
    }

    async fn present(&self, challenge: &ChallengeContext) -> Result<ChallengeLease, SolverError> {
        self.0.present(challenge).await
    }
}

impl Debug for DynChallengeSolver {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynChallengeSolver")
            .field("challenge_type", &self.0.challenge_type())
            .field("solver", &self.0.type_name())
            .finish()
    }
}
